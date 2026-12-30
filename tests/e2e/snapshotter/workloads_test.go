//go:build manual

package snapshotter

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/api/types/runc/options"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/errdefs"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

const erofsWorkloadDataAlignment = 2 << 20

type workload struct {
	name     string
	args     []string
	env      []string
	contains string
	needPort bool
}

type workloadConfig struct {
	sourceRegistry string
	concurrency    int
	retries        int
	timeout        time.Duration
}

var workloadCases = []workload{
	{
		name: "python",
		args: []string{"python3", "-c", `import hashlib, http.server, json, sqlite3, ssl, threading, urllib.request
con = sqlite3.connect("/tmp/t.db")
con.execute("CREATE TABLE kv(k TEXT, v TEXT)")
con.execute("INSERT INTO kv VALUES (?, ?)", ("nydus", hashlib.sha256(b"ok").hexdigest()))
row = con.execute("SELECT k, v FROM kv").fetchone()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"k": row[0], "v": row[1], "ssl": ssl.OPENSSL_VERSION}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
data = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{srv.server_port}/").read())
srv.shutdown()
assert data["k"] == "nydus" and len(data["v"]) == 64
print("python-ok")`},
		contains: "python-ok",
	},
	{
		name: "node",
		args: []string{"sh", "-eu", "-c", `node -e 'const crypto = require("crypto"), fs = require("fs"), http = require("http");
fs.writeFileSync("/tmp/node.txt", crypto.createHash("sha256").update("nydus").digest("hex"));
const srv = http.createServer((req, res) => res.end(fs.readFileSync("/tmp/node.txt", "utf8")));
srv.listen(0, "127.0.0.1", () => {
  http.get({host: "127.0.0.1", port: srv.address().port}, res => {
    let body = "";
    res.on("data", c => body += c);
    res.on("end", () => { srv.close(); if (body.length !== 64) process.exit(1); console.log("node-ok"); });
  });
});' && npm --version`},
		contains: "node-ok",
	},
	{
		name: "golang",
		env:  []string{"GOCACHE=/tmp/gocache", "GOPATH=/tmp/go", "GO111MODULE=on"},
		args: []string{"sh", "-eu", "-c", `mkdir -p /tmp/app && cd /tmp/app
cat <<'EOF' > main.go
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
)

func main() {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := sha256.Sum256([]byte("nydus"))
		_, _ = fmt.Fprint(w, hex.EncodeToString(h[:]))
	}))
	defer s.Close()
	resp, err := http.Get(s.URL)
	if err != nil || resp.StatusCode != 200 {
		panic(err)
	}
	fmt.Println("golang-ok")
}
EOF
go mod init example.com/app && go build -o /tmp/app/bin . && /tmp/app/bin`},
		contains: "golang-ok",
	},
	{
		name: "eclipse-temurin",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/Main.java
import java.nio.file.*;
import java.security.*;
public class Main {
  public static void main(String[] args) throws Exception {
    Path p = Path.of("/tmp/java.txt");
    Files.writeString(p, "nydus");
    byte[] d = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p));
    if (d.length != 32) System.exit(1);
    System.out.println("java-ok");
  }
}
EOF
javac /tmp/Main.java && java -cp /tmp Main`},
		contains: "java-ok",
	},
	{
		name:     "ruby",
		args:     []string{"ruby", "-rjson", "-rdigest", "-e", `File.write("/tmp/rb.json", JSON.generate({k: Digest::SHA256.hexdigest("nydus")})); d = JSON.parse(File.read("/tmp/rb.json")); raise unless d["k"].size == 64; puts "ruby-ok"`},
		contains: "ruby-ok",
	},
	{
		name:     "php",
		args:     []string{"php", "-r", `file_put_contents("/tmp/p.json", json_encode(["h" => hash("sha256", "nydus")])); $d = json_decode(file_get_contents("/tmp/p.json"), true); if (strlen($d["h"]) !== 64) exit(1); echo "php-ok\n";`},
		contains: "php-ok",
	},
	{
		name: "rust",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/main.rs
use std::fs;
fn main() {
    fs::write("/tmp/rs.txt", "nydus").unwrap();
    assert_eq!(fs::read_to_string("/tmp/rs.txt").unwrap(), "nydus");
    println!("rust-ok");
}
EOF
rustc /tmp/main.rs -o /tmp/main && /tmp/main`},
		contains: "rust-ok",
	},
	{
		name:     "perl",
		args:     []string{"perl", "-MDigest::SHA=sha256_hex", "-MJSON::PP", "-MFile::Temp=tempfile", "-e", `my ($fh, $f) = tempfile(); print $fh encode_json({h => sha256_hex("nydus")}); close $fh; open my $in, "<", $f; my $d = decode_json(do { local $/; <$in> }); die unless length($d->{h}) == 64; print "perl-ok\n";`},
		contains: "perl-ok",
	},
	{
		name:     "nginx",
		needPort: true,
		args: []string{"bash", "-eu", "-c", `cat <<EOF > /tmp/nginx.conf
pid /tmp/nginx.pid;
events {}
http {
  access_log off;
  error_log /tmp/nginx-err.log;
  client_body_temp_path /tmp/nginx-body;
  proxy_temp_path /tmp/nginx-proxy;
  fastcgi_temp_path /tmp/nginx-fcgi;
  uwsgi_temp_path /tmp/nginx-uwsgi;
  scgi_temp_path /tmp/nginx-scgi;
  server {
    listen 127.0.0.1:${WORKLOAD_PORT};
    root /usr/share/nginx/html;
    index index.html;
  }
}
EOF
nginx -c /tmp/nginx.conf -t
nginx -c /tmp/nginx.conf
trap 'nginx -c /tmp/nginx.conf -s quit || true' EXIT
for _ in $(seq 1 50); do
  if exec 3<>/dev/tcp/127.0.0.1/${WORKLOAD_PORT} 2>/dev/null; then
    printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
    cat <&3
    exec 3>&-
    exit 0
  fi
  sleep 0.1
done
exit 1`},
		contains: "Welcome to nginx!",
	},
	{
		name:     "httpd",
		needPort: true,
		args: []string{"bash", "-eu", "-c", `cat <<EOF > /tmp/httpd.conf
Include conf/httpd.conf
Listen 127.0.0.1:${WORKLOAD_PORT}
PidFile /tmp/httpd.pid
ErrorLog /tmp/httpd-err.log
EOF
sed -i 's/^Listen 80$/#Listen 80/' /usr/local/apache2/conf/httpd.conf
httpd -f /tmp/httpd.conf -t
httpd -f /tmp/httpd.conf
trap 'httpd -f /tmp/httpd.conf -k stop || true' EXIT
for _ in $(seq 1 50); do
  if exec 3<>/dev/tcp/127.0.0.1/${WORKLOAD_PORT} 2>/dev/null; then
    printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
    cat <&3
    exec 3>&-
    exit 0
  fi
  sleep 0.1
done
exit 1`},
		contains: "It works!",
	},
	{
		name:     "caddy",
		needPort: true,
		args: []string{"sh", "-eu", "-c", `cat <<EOF > /tmp/Caddyfile
{
  admin off
  auto_https off
}
http://127.0.0.1:${WORKLOAD_PORT} {
  respond "caddy-ok"
}
EOF
caddy validate --config /tmp/Caddyfile
caddy run --config /tmp/Caddyfile >/tmp/caddy.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 50 ]; do
  if out=$(wget -qO- "http://127.0.0.1:${WORKLOAD_PORT}/" 2>/dev/null); then
    echo "$out"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.1
done
cat /tmp/caddy.log >&2
exit 1`},
		contains: "caddy-ok",
	},
	{
		name: "haproxy",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/haproxy.cfg
global
  maxconn 64
defaults
  mode http
  timeout connect 5s
  timeout client 5s
  timeout server 5s
frontend f
  bind 127.0.0.1:8080
  http-request return status 200 content-type text/plain string "haproxy-ok\n"
EOF
haproxy -vv >/dev/null
haproxy -c -f /tmp/haproxy.cfg
echo haproxy-ok`},
		contains: "haproxy-ok",
	},
	{
		name:     "traefik",
		needPort: true,
		args: []string{"sh", "-eu", "-c", `traefik version >/dev/null
traefik --api.insecure=true --entryPoints.traefik.address="127.0.0.1:${WORKLOAD_PORT}" >/tmp/traefik.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 50 ]; do
  if out=$(wget -qO- "http://127.0.0.1:${WORKLOAD_PORT}/api/version" 2>/dev/null); then
    echo "$out"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.1
done
cat /tmp/traefik.log >&2
exit 1`},
		contains: "Version",
	},
	{
		name: "wordpress",
		args: []string{"bash", "-eu", "-c", `mkdir -p /run/lock
apache2ctl -t
php -l /usr/src/wordpress/wp-load.php
cp -a /usr/src/wordpress /tmp/wp
php -r 'require "/tmp/wp/wp-includes/version.php"; if (empty($wp_version)) exit(1); echo "wordpress-ok-" . $wp_version . "\n";'`},
		contains: "wordpress-ok-",
	},
	{
		name: "redis",
		args: []string{"sh", "-eu", "-c", `redis-server --port 0 --unixsocket /tmp/redis.sock --dir /tmp --daemonize yes
trap 'redis-cli -s /tmp/redis.sock SHUTDOWN NOSAVE >/dev/null 2>&1 || true' EXIT
i=0
while [ "$i" -lt 50 ] && [ ! -S /tmp/redis.sock ]; do
  i=$((i + 1))
  sleep 0.1
done
redis-cli -s /tmp/redis.sock SET k redis-ok >/dev/null
redis-cli -s /tmp/redis.sock SAVE >/dev/null
test -s /tmp/dump.rdb
redis-cli -s /tmp/redis.sock GET k`},
		contains: "redis-ok",
	},
	{
		name: "postgres",
		args: []string{"sh", "-eu", "-c", `mkdir -p /tmp/pgdata /tmp/pgrun && chown -R postgres:postgres /tmp/pgdata /tmp/pgrun
su -s /bin/sh postgres -c '
initdb -D /tmp/pgdata --auth=trust >/dev/null
pg_ctl -D /tmp/pgdata -l /tmp/pg.log -o "-k /tmp/pgrun -h \"\"" start >/dev/null
trap "pg_ctl -D /tmp/pgdata stop -m fast >/dev/null 2>&1 || true" EXIT
psql -h /tmp/pgrun -d postgres -v ON_ERROR_STOP=1 -tAc "CREATE TABLE t(v TEXT); INSERT INTO t VALUES (\$\$postgres-ok\$\$); SELECT v FROM t;"
'`},
		contains: "postgres-ok",
	},
	{
		name: "mariadb",
		args: []string{"sh", "-eu", "-c", `mkdir -p /tmp/mdb /tmp/mrun && chown -R mysql:mysql /tmp/mdb /tmp/mrun
mariadb-install-db --user=mysql --datadir=/tmp/mdb --auth-root-authentication-method=normal --force >/tmp/mdb-init.log 2>&1 || { cat /tmp/mdb-init.log >&2; exit 1; }
mariadbd --user=mysql --datadir=/tmp/mdb --skip-networking --socket=/tmp/mrun/m.sock --pid-file=/tmp/mrun/m.pid >/tmp/mdb.log 2>&1 &
pid=$!
trap 'mariadb-admin --socket=/tmp/mrun/m.sock shutdown >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 100 ]; do
  if mariadb-admin --socket=/tmp/mrun/m.sock ping >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 0.2
done
mariadb --socket=/tmp/mrun/m.sock -Nse "CREATE DATABASE t; USE t; CREATE TABLE kv(v VARCHAR(32)); INSERT INTO kv VALUES ('mariadb-ok'); SELECT v FROM kv;" || { cat /tmp/mdb.log >&2; exit 1; }`},
		contains: "mariadb-ok",
	},
	{
		name:     "memcached",
		needPort: true,
		args: []string{"bash", "-eu", "-c", `memcached -l 127.0.0.1 -p "${WORKLOAD_PORT}" -d -P /tmp/mc.pid
trap 'kill "$(cat /tmp/mc.pid)" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  if exec 3<>/dev/tcp/127.0.0.1/${WORKLOAD_PORT} 2>/dev/null; then
    printf 'set k 0 60 12\r\nmemcached-ok\r\nget k\r\nquit\r\n' >&3
    cat <&3
    exec 3>&-
    exit 0
  fi
  sleep 0.1
done
exit 1`},
		contains: "memcached-ok",
	},
	{
		name:     "rabbitmq",
		args:     []string{"sh", "-eu", "-c", `rabbitmqctl version >/dev/null && erl -noshell -eval 'ok = file:write_file("/tmp/erl.txt", <<"rabbitmq-ok">>), {ok, B} = file:read_file("/tmp/erl.txt"), io:format("~s~n", [B]), init:stop().'`},
		contains: "rabbitmq-ok",
	},
	{
		name:     "maven",
		args:     []string{"mvn", "--version"},
		contains: "Apache Maven",
	},
	{
		name:     "gradle",
		env:      []string{"GRADLE_USER_HOME=/tmp/gradle"},
		args:     []string{"gradle", "--no-daemon", "--version"},
		contains: "Gradle ",
	},
	{
		name: "gcc",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/main.cpp
#include <fstream>
#include <iostream>
#include <numeric>
#include <vector>
int main() {
  std::vector<int> v{1, 2, 3, 4};
  std::ofstream out("/tmp/cpp.txt");
  out << "gcc-ok-" << std::accumulate(v.begin(), v.end(), 0);
  out.close();
  std::ifstream in("/tmp/cpp.txt");
  std::string s;
  in >> s;
  std::cout << s << "\n";
}
EOF
g++ -O2 /tmp/main.cpp -o /tmp/main && /tmp/main`},
		contains: "gcc-ok-10",
	},
	{
		name:     "alpine",
		args:     []string{"sh", "-eu", "-c", `apk info -v >/dev/null && apk audit --system >/dev/null && echo alpine-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "alpine-ok",
	},
	{
		name:     "debian",
		args:     []string{"sh", "-eu", "-c", `dpkg --verify && echo debian-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "debian-ok",
	},
	{
		name:     "rockylinux",
		env:      []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo rockylinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "rockylinux-ok",
	},
	{
		name:     "elixir",
		args:     []string{"elixir", "-e", `File.write!("/tmp/ex.txt", :crypto.hash(:sha256, "nydus") |> Base.encode16(case: :lower)); if byte_size(File.read!("/tmp/ex.txt")) != 64, do: System.halt(1); IO.puts("elixir-ok")`},
		contains: "elixir-ok",
	},
	{
		name:     "erlang",
		args:     []string{"erl", "-noshell", "-eval", `ok = file:write_file("/tmp/erl.txt", <<"erlang-ok">>), {ok, B} = file:read_file("/tmp/erl.txt"), io:format("~s~n", [B]), init:stop().`},
		contains: "erlang-ok",
	},
	{
		name:     "julia",
		args:     []string{"julia", "-e", `using SHA; write("/tmp/jl.txt", bytes2hex(sha256("nydus"))); @assert length(read("/tmp/jl.txt", String)) == 64; println("julia-ok")`},
		contains: "julia-ok",
	},
	{
		name: "swift",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/main.swift
import Foundation
try "swift-ok".write(toFile: "/tmp/sw.txt", atomically: true, encoding: .utf8)
print(try String(contentsOfFile: "/tmp/sw.txt", encoding: .utf8))
EOF
swiftc /tmp/main.swift -o /tmp/main && /tmp/main`},
		contains: "swift-ok",
	},
	{
		name:     "pypy",
		args:     []string{"pypy3", "-c", `import hashlib, sqlite3; con = sqlite3.connect("/tmp/p.db"); con.execute("CREATE TABLE t(v TEXT)"); con.execute("INSERT INTO t VALUES (?)", (hashlib.sha256(b"nydus").hexdigest(),)); assert len(con.execute("SELECT v FROM t").fetchone()[0]) == 64; print("pypy-ok")`},
		contains: "pypy-ok",
	},
	{
		name:     "groovy",
		args:     []string{"groovy", "-e", `def f = new File("/tmp/gr.txt"); f.text = "groovy-ok"; println f.text`},
		contains: "groovy-ok",
	},
	{
		name:     "clojure",
		args:     []string{"clojure", "-M", "-e", `(spit "/tmp/clj.txt" "clojure-ok") (println (slurp "/tmp/clj.txt"))`},
		contains: "clojure-ok",
	},
	{
		name: "mono",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/Main.cs
using System;
using System.IO;
class M {
  static void Main() {
    File.WriteAllText("/tmp/cs.txt", "mono-ok");
    Console.WriteLine(File.ReadAllText("/tmp/cs.txt"));
  }
}
EOF
mcs /tmp/Main.cs -out:/tmp/main.exe && mono /tmp/main.exe`},
		contains: "mono-ok",
	},
	{
		name:     "composer",
		args:     []string{"sh", "-eu", "-c", `composer --version >/dev/null && php -r 'file_put_contents("/tmp/c.txt", "composer-ok"); echo file_get_contents("/tmp/c.txt") . "\n";'`},
		contains: "composer-ok",
	},
	{
		name:     "ubuntu",
		args:     []string{"sh", "-eu", "-c", `dpkg --verify && echo ubuntu-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "ubuntu-ok",
	},
	{
		name:     "fedora",
		env:      []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo fedora-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "fedora-ok",
	},
	{
		name:     "almalinux",
		env:      []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo almalinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "almalinux-ok",
	},
	{
		name:     "amazonlinux",
		env:      []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo amazonlinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "amazonlinux-ok",
	},
	{
		name:     "archlinux",
		env:      []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && pacman -Q bash glibc >/dev/null && echo archlinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
		contains: "archlinux-ok",
	},
	{
		name:     "buildpack-deps",
		args:     []string{"sh", "-eu", "-c", `mkdir -p /tmp/repo && cd /tmp/repo && git init -q && git config user.email test@example.com && git config user.name test && echo buildpack-ok > data.txt && git add data.txt && git commit -qm init && git clone -q /tmp/repo /tmp/clone && cat /tmp/clone/data.txt`},
		contains: "buildpack-ok",
	},
	{
		name:     "busybox",
		args:     []string{"/bin/sh", "-eu", "-c", `echo busybox-ok > /tmp/bb.txt && sha256sum /tmp/bb.txt >/dev/null && cat /tmp/bb.txt`},
		contains: "busybox-ok",
	},
	{
		name: "mysql",
		args: []string{"sh", "-eu", "-c", `mkdir -p /tmp/my /tmp/myrun && chown -R mysql:mysql /tmp/my /tmp/myrun
cp /usr/sbin/mysqld /tmp/mysqld
/tmp/mysqld --initialize-insecure --user=mysql --datadir=/tmp/my/data >/tmp/my-init.log 2>&1 || { cat /tmp/my-init.log >&2; exit 1; }
/tmp/mysqld --user=mysql --datadir=/tmp/my/data --skip-networking --mysqlx=0 --socket=/tmp/myrun/m.sock --pid-file=/tmp/myrun/m.pid >/tmp/my.log 2>&1 &
pid=$!
trap 'mysqladmin --socket=/tmp/myrun/m.sock shutdown >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 100 ]; do
  if mysqladmin --socket=/tmp/myrun/m.sock ping >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 0.2
done
mysql --socket=/tmp/myrun/m.sock -Nse "CREATE DATABASE t; USE t; CREATE TABLE kv(v VARCHAR(32)); INSERT INTO kv VALUES ('mysql-ok'); SELECT v FROM kv;" || { cat /tmp/my.log >&2; exit 1; }`},
		contains: "mysql-ok",
	},
	{
		name:     "mongo",
		needPort: true,
		args: []string{"sh", "-eu", "-c", `mkdir -p /tmp/mg
mongod --dbpath /tmp/mg --bind_ip 127.0.0.1 --port "${WORKLOAD_PORT}" --logpath /tmp/mg.log --fork >/dev/null
trap 'mongod --dbpath /tmp/mg --shutdown >/dev/null 2>&1 || true' EXIT
mongosh --quiet --host 127.0.0.1 --port "${WORKLOAD_PORT}" --eval 'db.t.insertOne({v:"mongo-ok"}); print(db.t.findOne().v)'`},
		contains: "mongo-ok",
	},
	{
		name:     "nats",
		args:     []string{"/nats-server", "--version"},
		contains: "nats-server:",
	},
	{
		name:     "eclipse-mosquitto",
		needPort: true,
		args: []string{"sh", "-eu", "-c", `cat <<EOF > /tmp/m.conf
listener ${WORKLOAD_PORT} 127.0.0.1
allow_anonymous true
EOF
mosquitto -c /tmp/m.conf >/tmp/m.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 50 ]; do
  if mosquitto_pub -h 127.0.0.1 -p "${WORKLOAD_PORT}" -t nydus/probe -m ok >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
mosquitto_sub -h 127.0.0.1 -p "${WORKLOAD_PORT}" -t nydus/test -C 1 > /tmp/sub.out &
sub=$!
sleep 0.2
mosquitto_pub -h 127.0.0.1 -p "${WORKLOAD_PORT}" -t nydus/test -m mosquitto-ok
wait "$sub"
cat /tmp/sub.out`},
		contains: "mosquitto-ok",
	},
	{
		name:     "registry",
		needPort: true,
		args: []string{"sh", "-eu", "-c", `cat <<EOF > /tmp/reg.yml
version: 0.1
storage:
  inmemory: {}
http:
  addr: 127.0.0.1:${WORKLOAD_PORT}
EOF
registry serve /tmp/reg.yml >/tmp/reg.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 50 ]; do
  if wget -qO- "http://127.0.0.1:${WORKLOAD_PORT}/v2/" >/dev/null 2>&1; then
    echo registry-ok
    exit 0
  fi
  i=$((i + 1))
  sleep 0.1
done
cat /tmp/reg.log >&2
exit 1`},
		contains: "registry-ok",
	},
	{
		name: "varnish",
		args: []string{"sh", "-eu", "-c", `cat <<'EOF' > /tmp/test.vcl
vcl 4.1;
backend default {
  .host = "127.0.0.1";
  .port = "8080";
}
EOF
varnishd -V >/dev/null 2>&1
varnishd -C -f /tmp/test.vcl >/dev/null
echo varnish-ok`},
		contains: "varnish-ok",
	},
	{
		name:     "tomcat",
		args:     []string{"catalina.sh", "version"},
		contains: "Apache Tomcat",
	},
	{
		name:     "flink",
		args:     []string{"flink", "--version"},
		contains: "Version:",
	},
	{
		name:     "fluentd",
		args:     []string{"sh", "-eu", "-c", `fluentd --version >/dev/null && ruby -e 'require "fluent/version"; puts "fluentd-ok-" + Fluent::VERSION'`},
		contains: "fluentd-ok-",
	},
}

func TestWorkloads(t *testing.T) {
	t.Parallel()
	node := newTestNode(t)
	cfg := loadWorkloadConfig(t)

	forEachWorkload(t, cfg, "workloads", "nydus", nil, func(t *testing.T, tc workload, reg *registry.Registry, target string) string {
		pulled := node.pullImage(t, target)
		t.Cleanup(func() {
			_ = node.client.ImageService().Delete(node.ctx, target, images.SynchronousDelete())
		})

		manifest, err := images.Manifest(node.ctx, node.client.ContentStore(), pulled.Target(), pulled.Platform())
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		dataBlobs := map[string]bool{}
		for _, layer := range manifest.Layers {
			if layer.Annotations[labelNydusBlob] != "true" {
				continue
			}

			dataBlobs[layer.Digest.String()] = true
			_, err := node.client.ContentStore().Info(node.ctx, layer.Digest)
			assert.True(t, errdefs.IsNotFound(err))
			assert.Zero(t, reg.Faults.Count(func(r registry.Request) bool {
				return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/blobs/"+layer.Digest.String())
			}))
		}

		if !assert.NotEmpty(t, dataBlobs) {
			t.FailNow()
		}

		out := node.runWorkload(t, pulled, tc, cfg.timeout)
		blobGets := reg.Faults.Count(func(r registry.Request) bool {
			if r.Method != http.MethodGet {
				return false
			}

			_, digest, ok := strings.Cut(r.Path, "/blobs/")
			return ok && dataBlobs[digest]
		})
		cached := false
		for digest := range dataBlobs {
			hex := strings.TrimPrefix(digest, "sha256:")
			if _, err := os.Stat(filepath.Join(node.rootDir, "cache", hex+mount.CacheDataSuffix)); err == nil {
				cached = true
				break
			}
		}

		assert.True(t, blobGets > 0 || cached)
		return out
	})

	if t.Failed() {
		return
	}

	assert.Contains(t, node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_start_failure_total 0")
	node.triggerGC(t)
	assert.Eventually(t, func() bool {
		return len(node.runningDaemons(t)) == 0
	}, gcTimeout, 200*time.Millisecond)
}

func TestEROFSWorkloads(t *testing.T) {
	t.Parallel()
	mount.MustHaveEROFS(t, fixture.Layout{Args: []string{"--compressor", "erofs-lz4"}})
	env.MustHaveFilesystem(t, "overlay")

	runcBin := runcBinary(t)
	cfg := loadWorkloadConfig(t)
	convertArgs := []string{
		"--compressor", "erofs-lz4",
		"--erofs-data-alignment", strconv.Itoa(erofsWorkloadDataAlignment),
	}

	forEachWorkload(t, cfg, "erofs-workloads", "erofs", convertArgs, func(t *testing.T, tc workload, _ *registry.Registry, target string) string {
		bootstrap, blobDir, imgCfg := pullNativeWorkloadImage(t, target)
		lower := filepath.Join(t.TempDir(), "lower")
		mount.EROFS(t, lower, bootstrap, mount.DeviceFiles(t, bootstrap, blobDir, ""))
		merged := mount.Overlay(t, lower)

		return runEROFSWorkload(t, runcBin, merged, imgCfg, tc, cfg.timeout)
	})
}

func loadWorkloadConfig(t *testing.T) workloadConfig {
	t.Helper()
	cfg := workloadConfig{
		sourceRegistry: "ghcr.io/dragonflyoss/nydus",
		concurrency:    env.Int(t, "NYDUS_E2E_WORKLOAD_CONCURRENCY", 5),
		retries:        env.Int(t, "NYDUS_E2E_WORKLOAD_RETRIES", 3),
		timeout:        env.Duration(t, "NYDUS_E2E_WORKLOAD_TIMEOUT", 3*time.Minute),
	}
	if v := os.Getenv("NYDUS_E2E_WORKLOAD_REGISTRY"); v != "" {
		cfg.sourceRegistry = strings.TrimRight(v, "/")
	}

	if !assert.Positive(t, cfg.concurrency) || !assert.GreaterOrEqual(t, cfg.retries, 0) || !assert.Positive(t, cfg.timeout) {
		t.FailNow()
	}

	return cfg
}

func forEachWorkload(t *testing.T, cfg workloadConfig, repoPrefix, tag string, convertArgs []string, run func(t *testing.T, tc workload, reg *registry.Registry, target string) string) {
	t.Helper()
	sem := make(chan struct{}, cfg.concurrency)
	total := len(workloadCases)
	var processed, succeeded atomic.Int64

	t.Run("run", func(t *testing.T) {
		for _, tc := range workloadCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sem <- struct{}{}
				defer func() { <-sem }()
				defer func() {
					if !t.Failed() {
						succeeded.Add(1)
					}

					t.Logf("[progress] %d/%d workloads processed, %d succeeded",
						processed.Add(1), total, succeeded.Load())
				}()

				reg := registry.Start(t)
				source := fmt.Sprintf("%s/%s:latest", cfg.sourceRegistry, tc.name)
				target := reg.Ref(repoPrefix+"/"+tc.name, tag)
				convertWorkload(t, source, target, cfg.retries, convertArgs...)

				out := run(t, tc, reg, target)
				assert.Contains(t, out, tc.contains)
			})
		}
	})
}

func (w workload) runtimeEnv(t *testing.T) []string {
	t.Helper()
	envs := append([]string(nil), w.env...)
	if w.needPort {
		envs = append(envs, "WORKLOAD_PORT="+strconv.Itoa(freePort(t)))
	}

	return envs
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	port := l.Addr().(*net.TCPAddr).Port
	assert.NoError(t, l.Close())
	return port
}

func convertWorkload(t *testing.T, source, target string, retries int, extraArgs ...string) {
	t.Helper()
	nydusify := env.Nydusify(t)
	nydus := env.Nydus(t)
	platform := "linux/" + runtime.GOARCH
	attempts := retries + 1

	for attempt := 1; attempt <= attempts; attempt++ {
		workDir, err := os.MkdirTemp("", "nydus-workload-*")
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		args := append([]string{
			"convert",
			"--source", source,
			"--target", target,
			"--builder", nydus,
			"--platform", platform,
			"--work-dir", workDir,
			"--target-plain-http",
			"--target-insecure",
		}, extraArgs...)
		out, err := env.Command(t, nydusify, args...).CombinedOutput()
		_ = os.RemoveAll(workDir)
		if err == nil {
			return
		}

		t.Logf("[convert %s] attempt %d/%d failed: %v\n%s", source, attempt, attempts, err, out)
		if attempt == attempts || !registry.IsTransientError(out) {
			assert.NoError(t, err)
			t.FailNow()
		}

		time.Sleep(time.Duration(attempt) * 10 * time.Second)
	}
}

func pullNativeWorkloadImage(t *testing.T, target string) (string, string, *v1.ConfigFile) {
	t.Helper()
	parsed, err := name.ParseReference(target, name.Insecure)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	img, err := remote.Image(parsed)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	imgCfg, err := img.ConfigFile()
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	manifest, err := img.Manifest()
	if !assert.NoError(t, err) || !assert.GreaterOrEqual(t, len(manifest.Layers), 2) {
		t.FailNow()
	}

	dir := t.TempDir()
	bootstrap := filepath.Join(dir, "image.boot")
	blobDir := filepath.Join(dir, "blobs")
	if !assert.NoError(t, os.MkdirAll(blobDir, 0o755)) {
		t.FailNow()
	}

	last := len(manifest.Layers) - 1
	blobCount := 0
	for i, desc := range manifest.Layers {
		layer, err := img.LayerByDigest(desc.Digest)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		if i == last {
			extractBootstrap(t, layer, bootstrap)
			continue
		}

		if desc.Annotations[labelNydusBlob] != "true" {
			continue
		}

		blobCount++
		rc, err := layer.Compressed()
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		dst, err := os.Create(filepath.Join(blobDir, desc.Digest.Hex))
		if !assert.NoError(t, err) {
			_ = rc.Close()
			t.FailNow()
		}

		_, copyErr := io.Copy(dst, rc)
		closeErr := dst.Close()
		_ = rc.Close()
		if !assert.NoError(t, copyErr) || !assert.NoError(t, closeErr) {
			t.FailNow()
		}
	}

	if !assert.Positive(t, blobCount) {
		t.FailNow()
	}

	return bootstrap, blobDir, imgCfg
}

func extractBootstrap(t *testing.T, layer v1.Layer, dst string) {
	t.Helper()
	rc, err := layer.Uncompressed()
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer func() { _ = rc.Close() }()

	tr := tar.NewReader(rc)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}

		if !assert.NoError(t, err) {
			t.FailNow()
		}

		if hdr.Name == "image/image.boot" {
			data, err := io.ReadAll(tr)
			if !assert.NoError(t, err) || !assert.NoError(t, os.WriteFile(dst, data, 0o644)) {
				t.FailNow()
			}

			return
		}
	}

	t.Fatalf("image/image.boot not found in bootstrap layer")
}

func runEROFSWorkload(t *testing.T, runcBin, rootfs string, imgCfg *v1.ConfigFile, tc workload, timeout time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(namespaces.WithNamespace(context.Background(), "default"), timeout)
	defer cancel()

	id := fmt.Sprintf("erofs-%08x", rand.Uint32())
	specOpts := []oci.SpecOpts{
		oci.WithDefaultSpec(),
		oci.WithRootFSPath(rootfs),
		oci.WithHostNamespace(specs.NetworkNamespace),
		oci.WithEnv(imgCfg.Config.Env),
		oci.WithProcessArgs(tc.args...),
	}
	if imgCfg.Config.WorkingDir != "" {
		specOpts = append(specOpts, oci.WithProcessCwd(imgCfg.Config.WorkingDir))
	}

	if imgCfg.Config.User != "" {
		specOpts = append(specOpts, oci.WithUser(imgCfg.Config.User))
	}

	if envs := tc.runtimeEnv(t); len(envs) > 0 {
		specOpts = append(specOpts, oci.WithEnv(envs))
	}

	spec, err := oci.GenerateSpec(ctx, nil, &containers.Container{ID: id}, specOpts...)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	spec.Process.Terminal = false
	spec.Root.Readonly = false

	bundleDir := t.TempDir()
	runcRoot := filepath.Join(t.TempDir(), "runc")
	data, err := json.Marshal(spec)
	if !assert.NoError(t, err) || !assert.NoError(t, os.WriteFile(filepath.Join(bundleDir, "config.json"), data, 0o600)) {
		t.FailNow()
	}

	t.Cleanup(func() {
		_ = exec.Command(runcBin, "--root", runcRoot, "delete", "--force", id).Run()
	})

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, runcBin, "--root", runcRoot, "run", id)
	cmd.Dir = bundleDir
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err != nil {
		t.Logf("erofs workload %s failed: %v\nstdout:\n%s\nstderr:\n%s", tc.name, err, stdout.String(), stderr.String())
		assert.NoError(t, err)
		t.FailNow()
	}

	return stdout.String()
}

func (n *testNode) runWorkload(t *testing.T, img containerd.Image, tc workload, timeout time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(n.ctx, timeout)
	defer cancel()

	specOpts := []oci.SpecOpts{
		oci.WithImageConfig(img),
		oci.WithProcessArgs(tc.args...),
		oci.WithHostNamespace(specs.NetworkNamespace),
	}
	if envs := tc.runtimeEnv(t); len(envs) > 0 {
		specOpts = append(specOpts, oci.WithEnv(envs))
	}

	id := fmt.Sprintf("w%08x", rand.Uint32())
	ctr, err := n.client.NewContainer(ctx, id,
		containerd.WithImage(img),
		containerd.WithSnapshotter(snapshotterPlugin),
		containerd.WithNewSnapshot(id, img),
		containerd.WithRuntime(plugins.RuntimeRuncV2, &options.Options{BinaryName: n.runcBin}),
		containerd.WithNewSpec(specOpts...),
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	c := &testContainer{Container: ctr, tasks: n.client.TaskService(), ctx: n.ctx}
	defer c.remove(t)

	var stdout, stderr bytes.Buffer
	task, err := ctr.NewTask(ctx, cio.NewCreator(cio.WithStreams(nil, &stdout, &stderr)))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	exited, err := task.Wait(ctx)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	if !assert.NoError(t, task.Start(ctx)) {
		t.FailNow()
	}

	n.assertDaemonRunning(t, "nydusd-"+n.imageChainID(t, img))

	var status containerd.ExitStatus
	select {
	case status = <-exited:
	case <-ctx.Done():
		_ = task.Kill(context.WithoutCancel(ctx), syscall.SIGKILL)
		t.Fatalf("workload %s timed out\nstdout:\n%s\nstderr:\n%s", tc.name, stdout.String(), stderr.String())
	}

	task.IO().Wait()
	_ = task.IO().Close()

	if status.Error() != nil || status.ExitCode() != 0 {
		t.Logf("workload %s exited with code %d (err=%v)\nstdout:\n%s\nstderr:\n%s",
			tc.name, status.ExitCode(), status.Error(), stdout.String(), stderr.String())
	}

	if !assert.NoError(t, status.Error()) || !assert.Zero(t, status.ExitCode()) {
		t.FailNow()
	}

	return stdout.String()
}
