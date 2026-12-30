//go:build manual

package snapshotter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
)

const (
	workloadRegistry      = "ghcr.io/dragonflyoss/nydus"
	workloadConcurrency   = 5
	workloadRetries       = 3
	workloadRetryInterval = 10 * time.Second
	workloadTimeout       = 3 * time.Minute
	erofsDataAlignment    = 2 << 20
	defaultWorkloadPATH   = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

func TestWorkloads(t *testing.T) {
	t.Parallel()
	nydusifyBin := env.Nydusify(t)
	nydusBin := env.Nydus(t)
	platform := "linux/" + runtime.GOARCH
	attempts := workloadRetries + 1

	tests := []struct {
		name     string
		args     []string
		env      []string
		contains string
		needPort bool
	}{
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
			name:     "pypy",
			args:     []string{"pypy3", "-c", `import hashlib, sqlite3; con = sqlite3.connect("/tmp/p.db"); con.execute("CREATE TABLE t(v TEXT)"); con.execute("INSERT INTO t VALUES (?)", (hashlib.sha256(b"nydus").hexdigest(),)); assert len(con.execute("SELECT v FROM t").fetchone()[0]) == 64; print("pypy-ok")`},
			contains: "pypy-ok",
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
			name:     "flink",
			args:     []string{"flink", "--version"},
			contains: "Version:",
		},
		{
			name:     "fluentd",
			args:     []string{"sh", "-eu", "-c", `fluentd --version >/dev/null && ruby -e 'require "fluent/version"; puts "fluentd-ok-" + Fluent::VERSION'`},
			contains: "fluentd-ok-",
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
			name:     "ubuntu",
			args:     []string{"sh", "-eu", "-c", `dpkg --verify && echo ubuntu-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
			contains: "ubuntu-ok",
		},
		{
			name:     "rockylinux",
			env:      []string{defaultWorkloadPATH},
			args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo rockylinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
			contains: "rockylinux-ok",
		},
		{
			name:     "fedora",
			env:      []string{defaultWorkloadPATH},
			args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo fedora-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
			contains: "fedora-ok",
		},
		{
			name:     "almalinux",
			env:      []string{defaultWorkloadPATH},
			args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo almalinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
			contains: "almalinux-ok",
		},
		{
			name:     "amazonlinux",
			env:      []string{defaultWorkloadPATH},
			args:     []string{"/bin/sh", "-eu", "-c", `test -L /bin && rpm -q bash glibc >/dev/null && ! (rpm -V bash glibc | grep -v '^missing') && echo amazonlinux-ok > /etc/nydus-workload && cat /etc/nydus-workload`},
			contains: "amazonlinux-ok",
		},
		{
			name:     "archlinux",
			env:      []string{defaultWorkloadPATH},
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
	}

	t.Run("FUSE", func(t *testing.T) {
		t.Parallel()
		node := newTestNode(t)
		t.Cleanup(func() {
			if t.Failed() {
				return
			}

			assert.Contains(t, node.getMetrics(t, "/metrics"), "nydus_snapshotter_daemon_start_failure_total 0")
			node.triggerGC(t)
			assert.Eventually(t, func() bool {
				return len(node.runningDaemons(t)) == 0
			}, gcTimeout, 200*time.Millisecond)
		})

		sem := make(chan struct{}, workloadConcurrency)
		var processed, succeeded atomic.Int64
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sem <- struct{}{}
				defer func() { <-sem }()
				defer func() {
					if !t.Failed() && !t.Skipped() {
						succeeded.Add(1)
					}

					t.Logf("[progress] %d/%d workloads processed, %d succeeded",
						processed.Add(1), len(tests), succeeded.Load())
				}()

				reg := registry.Start(t)
				source := fmt.Sprintf("%s/%s:latest", workloadRegistry, tc.name)
				target := reg.Ref("workloads/"+tc.name, "latest")
				args := []string{
					"convert",
					"--source", source,
					"--target", target,
					"--builder", nydusBin,
					"--platform", platform,
					"--target-plain-http",
				}
				for attempt := 1; attempt <= attempts; attempt++ {
					out, err := env.Command(t, nydusifyBin, args...).CombinedOutput()
					if err == nil {
						break
					}

					t.Logf("[convert %s] attempt %d/%d failed: %v\n%s", source, attempt, attempts, err, out)
					if attempt == attempts || !registry.IsTransientError(out) {
						assert.NoError(t, err)
						t.FailNow()
					}

					time.Sleep(time.Duration(attempt) * workloadRetryInterval)
				}

				envs := tc.env
				if tc.needPort {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if !assert.NoError(t, err) {
						t.FailNow()
					}

					port := listener.Addr().(*net.TCPAddr).Port
					assert.NoError(t, listener.Close())
					envs = append(slices.Clone(tc.env), "WORKLOAD_PORT="+strconv.Itoa(port))
				}

				img := node.pullImage(t, target)
				t.Cleanup(func() {
					_ = node.client.ImageService().Delete(node.ctx, target, images.SynchronousDelete())
				})

				manifest, err := images.Manifest(node.ctx, node.client.ContentStore(), img.Target(), img.Platform())
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				blobIDs := map[string]struct{}{}
				for _, layer := range manifest.Layers {
					if layer.Annotations[registry.LayerAnnotationNydusBlob] != "true" {
						continue
					}

					blobIDs[layer.Digest.Encoded()] = struct{}{}
					_, err := node.client.ContentStore().Info(node.ctx, layer.Digest)
					assert.True(t, errdefs.IsNotFound(err))
				}

				if !assert.NotEmpty(t, blobIDs) {
					t.FailNow()
				}

				dataBlobGets := func() int {
					return reg.Faults.Count(func(r registry.Request) bool {
						_, id, ok := strings.Cut(r.Path, "/blobs/sha256:")
						_, match := blobIDs[id]
						return r.Method == http.MethodGet && ok && match
					})
				}
				assert.Zero(t, dataBlobGets())

				ctx, cancel := context.WithTimeout(node.ctx, workloadTimeout)
				defer cancel()

				specOpts := []oci.SpecOpts{
					oci.WithImageConfig(img),
					oci.WithProcessArgs(tc.args...),
					oci.WithHostNamespace(specs.NetworkNamespace),
				}
				if len(envs) > 0 {
					specOpts = append(specOpts, oci.WithEnv(envs))
				}

				id := fmt.Sprintf("w%08x", rand.Uint32())
				ctr, err := node.client.NewContainer(ctx, id,
					containerd.WithImage(img),
					containerd.WithSnapshotter(snapshotterPlugin),
					containerd.WithNewSnapshot(id, img),
					containerd.WithRuntime(plugins.RuntimeRuncV2, &options.Options{BinaryName: node.runcBin}),
					containerd.WithNewSpec(specOpts...),
				)
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				defer (&testContainer{Container: ctr, ctx: node.ctx}).remove(t)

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

				node.assertDaemonRunning(t, "nydusd-"+node.imageChainID(t, img))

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

				fetched := dataBlobGets() > 0
				if !fetched {
					for blobID := range blobIDs {
						if _, err := os.Stat(filepath.Join(node.rootDir, "cache", blobID+mount.CacheDataSuffix)); err == nil {
							fetched = true
							break
						}
					}
				}

				assert.True(t, fetched)
				assert.Contains(t, stdout.String(), tc.contains)
			})
		}
	})

	t.Run("EROFS", func(t *testing.T) {
		t.Parallel()
		mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))
		env.MustHaveFilesystem(t, "overlay")

		runcBin := runcBinary(t)
		sem := make(chan struct{}, workloadConcurrency)
		var processed, succeeded atomic.Int64
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				sem <- struct{}{}
				defer func() { <-sem }()
				defer func() {
					if !t.Failed() && !t.Skipped() {
						succeeded.Add(1)
					}

					t.Logf("[progress] %d/%d workloads processed, %d succeeded",
						processed.Add(1), len(tests), succeeded.Load())
				}()

				reg := registry.Start(t)
				source := fmt.Sprintf("%s/%s:latest", workloadRegistry, tc.name)
				target := reg.Ref("workloads/"+tc.name, "latest")
				args := []string{
					"convert",
					"--source", source,
					"--target", target,
					"--builder", nydusBin,
					"--platform", platform,
					"--target-plain-http",
					"--compressor", "erofs-lz4",
					"--erofs-data-alignment", strconv.Itoa(erofsDataAlignment),
				}
				for attempt := 1; attempt <= attempts; attempt++ {
					out, err := env.Command(t, nydusifyBin, args...).CombinedOutput()
					if err == nil {
						break
					}

					t.Logf("[convert %s] attempt %d/%d failed: %v\n%s", source, attempt, attempts, err, out)
					if attempt == attempts || !registry.IsTransientError(out) {
						assert.NoError(t, err)
						t.FailNow()
					}

					time.Sleep(time.Duration(attempt) * workloadRetryInterval)
				}

				envs := tc.env
				if tc.needPort {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if !assert.NoError(t, err) {
						t.FailNow()
					}

					port := listener.Addr().(*net.TCPAddr).Port
					assert.NoError(t, listener.Close())
					envs = append(slices.Clone(tc.env), "WORKLOAD_PORT="+strconv.Itoa(port))
				}

				dir := t.TempDir()
				img, cfg, err := registry.Pull(target, filepath.Join(dir, "image"))
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				lower := filepath.Join(dir, "lower")
				mount.EROFS(t, lower, img.Bootstrap, mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, ""))
				rootfs := mount.Overlay(t, lower)

				ctx, cancel := context.WithTimeout(namespaces.WithNamespace(context.Background(), "default"), workloadTimeout)
				defer cancel()

				id := fmt.Sprintf("erofs-%08x", rand.Uint32())
				specOpts := []oci.SpecOpts{
					oci.WithRootFSPath(rootfs),
					oci.WithHostNamespace(specs.NetworkNamespace),
					oci.WithEnv(cfg.Env),
					oci.WithProcessArgs(tc.args...),
				}
				if cfg.WorkingDir != "" {
					specOpts = append(specOpts, oci.WithProcessCwd(cfg.WorkingDir))
				}

				if cfg.User != "" {
					specOpts = append(specOpts, oci.WithUser(cfg.User))
				}

				if len(envs) > 0 {
					specOpts = append(specOpts, oci.WithEnv(envs))
				}

				spec, err := oci.GenerateSpec(ctx, nil, &containers.Container{ID: id}, specOpts...)
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				data, err := json.Marshal(spec)
				if !assert.NoError(t, err) || !assert.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600)) {
					t.FailNow()
				}

				runcRoot := filepath.Join(dir, "runc")
				t.Cleanup(func() {
					_ = exec.Command(runcBin, "--root", runcRoot, "delete", "--force", id).Run()
				})

				var stdout, stderr bytes.Buffer
				cmd := exec.CommandContext(ctx, runcBin, "--root", runcRoot, "run", id)
				cmd.Dir = dir
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				cmd.WaitDelay = 5 * time.Second
				if err := cmd.Run(); err != nil {
					t.Logf("erofs workload %s failed: %v\nstdout:\n%s\nstderr:\n%s", tc.name, err, stdout.String(), stderr.String())
					assert.NoError(t, err)
					t.FailNow()
				}

				assert.Contains(t, stdout.String(), tc.contains)
			})
		}
	})
}
