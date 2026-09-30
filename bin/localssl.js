#!/usr/bin/env node

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const os = require('os');
const { execSync } = require('child_process');
const qrcode = require('qrcode-terminal');
const httpProxy = require('http-proxy');

const HOME_DIR = os.homedir();
const ROOT_CA_DIR = path.join(HOME_DIR, '.localssl');
const ROOT_CA_CERT = path.join(ROOT_CA_DIR, 'rootCA.pem');
const ROOT_CA_KEY = path.join(ROOT_CA_DIR, 'rootCA-key.pem');

function ensureRootCA() {
  if (!fs.existsSync(ROOT_CA_DIR)) {
    fs.mkdirSync(ROOT_CA_DIR, { recursive: true });
  }

  if (!fs.existsSync(ROOT_CA_CERT) || !fs.existsSync(ROOT_CA_KEY)) {
    console.log('⚡️ Initializing LocalSSL Root CA Authority...');
    const cnf = path.join(ROOT_CA_DIR, 'rootCA.cnf');
    fs.writeFileSync(
      cnf,
      `[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
prompt = no

[req_distinguished_name]
CN = LocalSSL Development Root Authority
O = LocalSSL Dev
OU = Root Authority

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
`
    );

    execSync(
      `openssl req -x509 -new -nodes -newkey rsa:4096 -keyout "${ROOT_CA_KEY}" -out "${ROOT_CA_CERT}" -days 3650 -config "${cnf}"`,
      { stdio: 'inherit' }
    );
    try {
      fs.unlinkSync(cnf);
    } catch {}
    console.log(`✅ Root CA created at ${ROOT_CA_DIR}\n`);
  }
}

function getPrimaryIp() {
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal && iface.address !== '127.0.0.1') {
        return iface.address;
      }
    }
  }
  return '127.0.0.1';
}

function generateCertificates(lanIp, outDir) {
  ensureRootCA();

  if (!fs.existsSync(outDir)) {
    fs.mkdirSync(outDir, { recursive: true });
  }

  const sslipDomain = `${lanIp}.sslip.io`;
  const cnfFile = path.join(outDir, 'openssl-san.cnf');
  const serverKey = path.join(outDir, 'server-key.pem');
  const serverCsr = path.join(outDir, 'server.csr');
  const serverPem = path.join(outDir, 'server.pem');
  const fullchain = path.join(outDir, 'fullchain.pem');
  const keystoreP12 = path.join(outDir, 'keystore.p12');

  fs.writeFileSync(
    cnfFile,
    `[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = ${sslipDomain}
O = Local Development
OU = Dev SSL

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
DNS.2 = ${sslipDomain}
DNS.3 = *.${sslipDomain}
DNS.4 = *.localhost
IP.1 = 127.0.0.1
IP.2 = ${lanIp}
`
  );

  execSync(
    `openssl req -new -newkey rsa:2048 -nodes -keyout "${serverKey}" -out "${serverCsr}" -config "${cnfFile}"`,
    { stdio: 'inherit' }
  );

  execSync(
    `openssl x509 -req -in "${serverCsr}" -CA "${ROOT_CA_CERT}" -CAkey "${ROOT_CA_KEY}" -CAcreateserial -out "${serverPem}" -days 825 -sha256 -extfile "${cnfFile}" -extensions v3_req`,
    { stdio: 'inherit' }
  );

  // Combine fullchain
  const certContent = fs.readFileSync(serverPem);
  const rootContent = fs.readFileSync(ROOT_CA_CERT);
  fs.writeFileSync(fullchain, Buffer.concat([certContent, rootContent]));

  // Java PKCS12 keystore
  execSync(
    `openssl pkcs12 -export -in "${serverPem}" -inkey "${serverKey}" -out "${keystoreP12}" -name localssl -password pass:changeit`,
    { stdio: 'inherit' }
  );

  try {
    fs.unlinkSync(serverCsr);
    fs.unlinkSync(cnfFile);
  } catch {}

  return { serverPem, serverKey, fullchain, keystoreP12, outDir, sslipDomain };
}

const args = process.argv.slice(2);
const command = args[0] || 'help';

if (command === 'init') {
  ensureRootCA();
  console.log('✅ LocalSSL Root Authority is ready.');
} else if (command === 'cert') {
  const lanIp = args[1] || getPrimaryIp();
  const outDir = args[2] || path.join(process.cwd(), 'certs');
  console.log(`🔐 Generating certificates for LAN IP: ${lanIp}...`);
  const res = generateCertificates(lanIp, outDir);
  console.log(`\n✅ Certificates generated in ${res.outDir}:`);
  console.log(`  ├── server.pem     (Server certificate)`);
  console.log(`  ├── server-key.pem (Private key)`);
  console.log(`  ├── fullchain.pem  (Server cert + Root CA)`);
  console.log(`  └── keystore.p12   (Java / Spring Boot keystore, password: changeit)\n`);
} else if (command === 'serve') {
  ensureRootCA();
  const lanIp = getPrimaryIp();
  const port = parseInt(args[1] || '8000', 10);

  const server = http.createServer((req, res) => {
    if (req.url === '/rootCA.pem' || req.url === '/download') {
      res.writeHead(200, {
        'Content-Type': 'application/x-x509-ca-cert',
        'Content-Disposition': 'attachment; filename="rootCA.pem"',
      });
      res.end(fs.readFileSync(ROOT_CA_CERT));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`
      <!DOCTYPE html>
      <html>
      <head>
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Install LocalSSL Root CA</title>
        <style>
          body { font-family: -apple-system, sans-serif; text-align: center; padding: 40px 20px; background: #0f172a; color: #fff; }
          .card { max-width: 480px; margin: 0 auto; background: #1e293b; padding: 30px; border-radius: 20px; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.5); }
          .btn { display: inline-block; background: #3b82f6; color: #fff; font-weight: bold; padding: 14px 28px; border-radius: 12px; text-decoration: none; font-size: 18px; margin: 20px 0; }
          h1 { font-size: 24px; margin-bottom: 10px; }
          p { color: #94a3b8; font-size: 14px; line-height: 1.6; }
          ol { text-align: left; color: #cbd5e1; font-size: 14px; line-height: 1.8; margin-top: 20px; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>🔐 LocalSSL Certificate</h1>
          <p>Install this certificate once to enable trusted green-padlock HTTPS on your phone.</p>
          <a href="/rootCA.pem" class="btn">📥 Download Root CA</a>
          <ol>
            <li><strong>iOS:</strong> Install profile in Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; Enable Full Trust.</li>
            <li><strong>Android:</strong> Settings &rarr; Security &rarr; Install a Certificate &rarr; CA Certificate.</li>
          </ol>
        </div>
      </body>
      </html>
    `);
  });

  server.listen(port, '0.0.0.0', () => {
    console.clear();
    console.log('====================================================');
    console.log('📱 Scan QR Code on your Phone to Install Root CA:');
    console.log('====================================================');
    qrcode.generate(`http://${lanIp}:${port}`, { small: true });
    console.log(`\n🔗 Mobile Download URL: http://${lanIp}:${port}\n`);
    console.log('Press Ctrl+C to stop server.');
  });
} else if (command === 'proxy') {
  ensureRootCA();
  const targetPort = parseInt(args[1] || '3000', 10);
  const httpsPort = parseInt(args[2] || String(targetPort + 400), 10);
  const lanIp = getPrimaryIp();
  const domain = `${lanIp}.sslip.io`;

  const certDir = path.join(ROOT_CA_DIR, 'certs');
  const certs = generateCertificates(lanIp, certDir);

  const proxy = httpProxy.createProxyServer({
    target: `http://127.0.0.1:${targetPort}`,
    ws: true,
    xfwd: true,
  });

  proxy.on('error', (err, req, res) => {
    if (res && res.writeHead) {
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end(`Proxy Error: Could not connect to http://127.0.0.1:${targetPort}. Make sure your dev server is running!`);
    }
  });

  const server = https.createServer(
    {
      key: fs.readFileSync(certs.serverKey),
      cert: fs.readFileSync(certs.fullchain),
    },
    (req, res) => {
      proxy.web(req, res);
    }
  );

  server.on('upgrade', (req, socket, head) => {
    proxy.ws(req, socket, head);
  });

  server.listen(httpsPort, '0.0.0.0', () => {
    const desktopUrl = `https://localhost:${httpsPort}`;
    const mobileUrl = `https://${domain}:${httpsPort}`;

    console.clear();
    console.log('====================================================');
    console.log('🚀 Zero-Config HTTPS Reverse Proxy Running!');
    console.log('====================================================');
    console.log(`▶ Forwarding To:    http://127.0.0.1:${targetPort}`);
    console.log(`▶ Desktop HTTPS:    ${desktopUrl}`);
    console.log(`▶ Mobile HTTPS:     ${mobileUrl}`);
    console.log('====================================================');
    console.log('📱 Scan with your phone to open your HTTPS dev app:');
    qrcode.generate(mobileUrl, { small: true });
    console.log(`\n🔗 Open directly on phone: ${mobileUrl}\n`);
  });
} else {
  console.log(`
LocalSSL CLI — Multi-Device Local HTTPS & Certificate Engine

Usage:
  localssl init                       Initialize or verify local Root CA
  localssl cert [ip] [outDir]         Generate SSL certificates for LAN IP + sslip.io + Java PKCS12
  localssl serve [port]               Host 1-click mobile installer page with Terminal QR code
  localssl proxy <targetPort> [port]  Zero-config HTTPS reverse proxy with WebSockets + QR pairing

Examples:
  localssl proxy 3000                 (Exposes http://localhost:3000 over https://<IP>.sslip.io:3400)
  localssl serve 8000                 (1-click Root CA download for phone)
  localssl cert 192.168.1.50 ./certs
  `);
}
