set -u
cd /tmp && rm -rf pq && mkdir pq && cd pq
openssl version
echo "== KEM groups"; openssl list -tls-groups 2>/dev/null | tr ':' '\n' | grep -i mlkem
echo "== sigalgs (ML-DSA)"; openssl list -tls-signature-algorithms 2>/dev/null | tr ':' '\n' | grep -i mldsa
for n in s c; do
  openssl req -x509 -newkey mldsa87 -keyout $n.key -out $n.crt -nodes -subj "/CN=peer-$n" -days 1 2>/dev/null || echo "keygen $n failed"
done
openssl x509 -in s.crt -noout -text | grep -E "Signature Algorithm|Public Key Algorithm" | head -2
for g in SecP384r1MLKEM1024 X25519MLKEM1024 MLKEM1024 X25519MLKEM768; do
  echo "== group $g"
  (sleep 10) | timeout 30 openssl s_server -accept 44330 -tls1_3 -cert s.crt -key s.key -Verify 1 -CAfile c.crt -groups $g -sigalgs mldsa87 -naccept 1 -quiet >srv.log 2>&1 &
  sleep 1
  echo hi | timeout 5 openssl s_client -connect 127.0.0.1:44330 -tls1_3 -cert c.crt -key c.key -CAfile s.crt -groups $g -sigalgs mldsa87 -verify_return_error 2>&1 | grep -E "Negotiated TLS1.3 group|Peer signature type|Verify return code|Protocol|Cipher is|error|alert" | sort -u | head -8
  wait 2>/dev/null; grep -iE "error|alert|verify" srv.log | head -3
done
