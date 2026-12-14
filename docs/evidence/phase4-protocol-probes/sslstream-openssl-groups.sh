# Probe: can .NET 10 SslStream (Linux, OpenSSL 3.5) negotiate SecP384r1MLKEM1024, and can the group be controlled?
export DOTNET_ROOT=/opt/dotnet PATH=/opt/dotnet:$PATH DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
P=/mnt/c/projects/it/IT.Network/docs/evidence/phase4-protocol-probes
rm -rf /tmp/sslprobe && mkdir /tmp/sslprobe && cd /tmp/sslprobe
cp $P/sslstreamprobe/{Program.cs,sslstreamprobe.csproj} $P/Directory.*.props .
dotnet build -c Release -v q -o out 2>&1 | grep -E " error |rror\(s\)" | head -5
echo "== in-process SslStream loopback, mutual ML-DSA-87"; ./out/sslstreamprobe | grep -E "RESULT|client:|saw"
openssl req -x509 -newkey mldsa87 -keyout s.key -out s.crt -nodes -subj "/CN=server" -days 1 2>/dev/null
printf 'openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = system_default_sect\n[system_default_sect]\nGroups = SecP384r1MLKEM1024\n' > force1024.cnf
run() { # $1 label, $2 server groups, $3 client OPENSSL_CONF (or empty)
  echo "== $1"
  (sleep 20) | timeout 30 openssl s_server -accept 44331 -tls1_3 -cert s.crt -key s.key -Verify 1 -groups "$2" -naccept 1 >srv.log 2>&1 &
  sleep 1
  OPENSSL_CONF="${3:-/usr/lib/ssl/openssl.cnf}" timeout 20 ./out/sslstreamprobe client 44331 2>&1 | grep -E "RESULT|error:"
  wait 2>/dev/null
}
run "server only SecP384r1MLKEM1024, .NET default client (expect FAIL: not offered by default)" SecP384r1MLKEM1024 ""
run "server default-like groups, .NET default client (expect OK, group not reported by .NET)" "X25519MLKEM768:X25519:SecP384r1MLKEM1024:secp384r1" ""
run "server only SecP384r1MLKEM1024, .NET client OPENSSL_CONF Groups=SecP384r1MLKEM1024 (expect OK)" SecP384r1MLKEM1024 $PWD/force1024.cnf
run "server only X25519MLKEM768, .NET client forced SecP384r1MLKEM1024 (expect FAIL)" X25519MLKEM768 $PWD/force1024.cnf