// R36-22c: Keycloak's JGroups port refuses a peer without the cluster's
// certificate. Run inside a Keycloak pod (java's single-file launch):
//   java MtlsProbe.java <host> <port> plain|nocert|rogue [rogue.p12 <pass>]
// Prints "CONNECTED" (plain) or "SERVER-TLS <subject>" (the server spoke
// TLS) once the port answered — the harness requires it, so a closed port
// never passes as a refusal — then exactly one
// of "REFUSED <why>" (the peer was dropped) or "ACCEPTED" (it was not).
import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.X509Certificate;
import javax.net.ssl.*;

public class MtlsProbe {
    public static void main(String[] a) throws Exception {
        String host = a[0];
        int port = Integer.parseInt(a[1]);
        String mode = a[2];
        try {
            if (mode.equals("plain")) {
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(host, port), 5000);
                    System.out.println("CONNECTED");
                    s.setSoTimeout(8000);
                    s.getOutputStream().write("not-tls-not-a-peer\n".getBytes());
                    s.getOutputStream().flush();
                    verdict(s.getInputStream());
                }
                return;
            }
            KeyManager[] km = null;
            if (mode.equals("rogue")) {
                KeyStore ks = KeyStore.getInstance("PKCS12");
                try (FileInputStream in = new FileInputStream(a[3])) { ks.load(in, a[4].toCharArray()); }
                KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, a[4].toCharArray());
                km = kmf.getKeyManagers();
            }
            TrustManager[] trustAll = {new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String t) {}
                public void checkServerTrusted(X509Certificate[] c, String t) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(km, trustAll, new SecureRandom());
            try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                s.connect(new InetSocketAddress(host, port), 5000);
                s.setSoTimeout(8000);
                s.startHandshake();
                X509Certificate srv = (X509Certificate) s.getSession().getPeerCertificates()[0];
                System.out.println("SERVER-TLS " + srv.getSubjectX500Principal());
                s.getOutputStream().write(new byte[]{0, 0, 0, 1});
                s.getOutputStream().flush();
                verdict(s.getInputStream());
            }
        } catch (Exception e) {
            // Any failure once the port answered: the peer was dropped (the
            // harness requires CONNECTED / SERVER-TLS before it).
            System.out.println("REFUSED " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    // The peer is dropped when the server closes the connection (whatever it
    // sent first: a TLS server answers plain bytes with an alert record);
    // a connection still open after the timeout is a peer kept.
    static void verdict(InputStream in) throws IOException {
        int n = 0;
        try {
            while (in.read() >= 0) {
                n++;
            }
            System.out.println("REFUSED EOF (after " + n + " bytes)");
        } catch (SocketTimeoutException e) {
            System.out.println("ACCEPTED (held open after " + n + " bytes)");
        }
        System.out.flush();
    }
}
