export DOTNET_ROOT=/opt/dotnet PATH=/opt/dotnet:$PATH DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
rm -rf /tmp/bcp && mkdir /tmp/bcp && cd /tmp/bcp
cp /mnt/c/projects/it/IT.Network/docs/evidence/phase4-protocol-probes/bcprobe/{Program.cs,bcprobe.csproj} /mnt/c/projects/it/IT.Network/docs/evidence/phase4-protocol-probes/Directory.*.props .
dotnet publish -c Release -r linux-x64 -o aot 2>&1 | grep -Ei "warn|error" | grep -v "0 Warn" | head -8
ls -la aot/bcprobe | awk '{print "aot size", $5}'
echo "== AOT loopback"; ./aot/bcprobe loopback
openssl req -x509 -newkey mldsa87 -keyout s.key -out s.crt -nodes -subj "/CN=openssl-server" -days 1 2>/dev/null
openssl req -x509 -newkey mldsa87 -keyout c.key -out c.crt -nodes -subj "/CN=openssl-client" -days 1 2>/dev/null
echo "== BC(AOT) client -> openssl s_server (SecP384r1MLKEM1024 only, mldsa87 only, client cert required)"
(sleep 20) | timeout 30 openssl s_server -accept 44340 -tls1_3 -cert s.crt -key s.key -Verify 1 -groups SecP384r1MLKEM1024 -sigalgs mldsa87 -naccept 1 >srv.log 2>&1 &
sleep 1; timeout 20 ./aot/bcprobe client 44340; sleep 1; wait 2>/dev/null
grep -E "Shared|group|Peer signature|subject|hello|ERROR|error" srv.log | head -6
echo "== openssl s_client -> BC(AOT) server"
timeout 30 ./aot/bcprobe server 44341 > bcsrv.log 2>&1 &
sleep 2
echo hello | timeout 10 openssl s_client -connect 127.0.0.1:44341 -tls1_3 -cert c.crt -key c.key -groups SecP384r1MLKEM1024 -sigalgs mldsa87 2>&1 | grep -E "Negotiated TLS1.3 group|Peer signature type|Protocol|Cipher is|error|alert" | sort -u
wait 2>/dev/null; cat bcsrv.log
echo "== openssl s_client offering only X25519MLKEM768 -> BC server (must fail)"
timeout 30 ./aot/bcprobe server 44342 > bcsrv2.log 2>&1 &
sleep 2
echo hello | timeout 10 openssl s_client -connect 127.0.0.1:44342 -tls1_3 -cert c.crt -key c.key -groups X25519MLKEM768 2>&1 | grep -Ei "alert|error|Negotiated" | head -3
sleep 1; wait 2>/dev/null; cat bcsrv2.log