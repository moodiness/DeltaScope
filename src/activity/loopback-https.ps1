# Integration fixture. No certificate is installed. Both ends run in this process.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

public static class LoopbackFixture {
    public static void Download() {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        using (var rsa = RSA.Create()) {
            rsa.KeySize = 2048;
            var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using (var generated = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5)))
            using (var cert = new X509Certificate2(generated.Export(X509ContentType.Pfx))) {
                listener.Start();
                try {
                    var serve = Task.Run(() => {
                        using (var socket = listener.AcceptTcpClient())
                        using (var stream = new SslStream(socket.GetStream(), false)) {
                            stream.AuthenticateAsServer(cert, false, SslProtocols.Tls12, false);
                            var request = new StreamReader(stream, Encoding.ASCII);
                            if (request.ReadLine() != "GET / HTTP/1.1") throw new IOException("Unexpected request");
                            while (!String.IsNullOrEmpty(request.ReadLine())) {}
                            var header = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n");
                            stream.Write(header, 0, header.Length);
                            var chunk = new byte[16384];
                            for (int i = 0; i < 64; i++) stream.Write(chunk, 0, chunk.Length);
                        }
                    });
                    using (var client = new TcpClient()) {
                        client.ReceiveTimeout = 10000;
                        client.Connect((IPEndPoint)listener.LocalEndpoint);
                        using (var tls = new SslStream(client.GetStream(), false,
                            (sender, remote, chain, errors) => remote != null && remote.GetCertHashString() == cert.GetCertHashString())) {
                            tls.AuthenticateAsClient("localhost", null, SslProtocols.Tls12, false);
                            var request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                            tls.Write(request, 0, request.Length);
                            var result = new MemoryStream();
                            tls.CopyTo(result);
                            var text = Encoding.ASCII.GetString(result.ToArray());
                            if (!tls.IsEncrypted || !text.StartsWith("HTTP/1.1 200") || text.Length - text.IndexOf("\r\n\r\n", StringComparison.Ordinal) - 4 != 1048576)
                                throw new IOException("Incomplete HTTPS transfer");
                        }
                    }
                    serve.Wait();
                } finally { listener.Stop(); }
            }
        }
    }
}
'@
[LoopbackFixture]::Download()
