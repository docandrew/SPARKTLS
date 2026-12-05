with SPARKTLS_Reassembly_G;
pragma Elaborate_All (SPARKTLS_Reassembly_G);

--  The historical 128 KB handshake-reassembly instance (#90 carve split
--  the ADT into SPARKTLS_Reassembly_G). Same name, same operations, same
--  proofs -- existing users are textually unchanged.

--  64 KB: every accepted handshake message is already bounded by the
--  Transcript_Capacity policy checks at the record layer (client.adb,
--  server.adb, server-tls13.adb). Sized to accommodate multi-certificate
--  post-quantum ML-DSA-87 chains plus stapled OCSP responses. Kept equal
--  to Transcript_Capacity by a Compile_Time_Error in sparktls.ads.
package SPARKTLS_Reassembly is new SPARKTLS_Reassembly_G (Capacity => 65_536);
