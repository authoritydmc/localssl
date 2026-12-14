#!/usr/bin/env node

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const os = require('os');
const crypto = require('crypto');
const forge = require('node-forge');
const qrcode = require('qrcode-terminal');
const net = require('net');

const HOME_DIR = os.homedir();
const ROOT_CA_DIR = path.join(HOME_DIR, '.localssl');
const ROOT_CA_CERT = path.join(ROOT_CA_DIR, 'rootCA.pem');
const ROOT_CA_KEY = path.join(ROOT_CA_DIR, 'rootCA-key.pem');

function generateSerialNumber() {
  return '01' + crypto.randomBytes(15).toString('hex');
}

function ensureRootCA() {
  if (!fs.existsSync(ROOT_CA_DIR)) {
    fs.mkdirSync(ROOT_CA_DIR, { recursive: true });
  }

  if (!fs.existsSync(ROOT_CA_CERT) || !fs.existsSync(ROOT_CA_KEY)) {
    console.log('⚡️ Initializing LocalSSL Root CA Authority...');

    const caKeyPair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 4096,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });

    const caCert = forge.pki.createCertificate();
    caCert.publicKey = forge.pki.publicKeyFromPem(caKeyPair.publicKey);
    caCert.serialNumber = generateSerialNumber();
    caCert.validity.notBefore = new Date();
    caCert.validity.notAfter = new Date();
    caCert.validity.notAfter.setFullYear(caCert.validity.notBefore.getFullYear() + 10);

    const caAttrs = [
      { name: 'commonName', value: 'LocalSSL Development Root Authority' },
      { name: 'organizationName', value: 'LocalSSL Dev' },
      { shortName: 'OU', value: 'Root Authority' },
    ];
    caCert.setSubject(caAttrs);
    caCert.setIssuer(caAttrs);
    caCert.setExtensions([
      { name: 'basicConstraints', cA: true, critical: true },
      { name: 'keyUsage', keyCertSign: true, cRLSign: true, digitalSignature: true, critical: true },
      { name: 'subjectKeyIdentifier' },
    ]);

    const caPrivateKeyForge = forge.pki.privateKeyFromPem(caKeyPair.privateKey);
    caCert.sign(caPrivateKeyForge, forge.md.sha256.create());

    const caCertPem = forge.pki.certificateToPem(caCert);

    fs.writeFileSync(ROOT_CA_KEY, caKeyPair.privateKey, { mode: 0o600 });
    fs.writeFileSync(ROOT_CA_CERT, caCertPem);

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
  const serverKeyPath = path.join(outDir, 'server-key.pem');
  const serverPemPath = path.join(outDir, 'server.pem');
  const fullchainPath = path.join(outDir, 'fullchain.pem');
  const keystoreP12Path = path.join(outDir, 'keystore.p12');

  const caPrivateKeyPem = fs.readFileSync(ROOT_CA_KEY, 'utf8');
  const caCertPem = fs.readFileSync(ROOT_CA_CERT, 'utf8');
  const caPrivateKeyForge = forge.pki.privateKeyFromPem(caPrivateKeyPem);
  const caCertForge = forge.pki.certificateFromPem(caCertPem);

  // Generate 2048-bit server key pair
  const serverKeyPair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  const serverCert = forge.pki.createCertificate();
  serverCert.publicKey = forge.pki.publicKeyFromPem(serverKeyPair.publicKey);
  serverCert.serialNumber = generateSerialNumber();
  serverCert.validity.notBefore = new Date();
  serverCert.validity.notAfter = new Date();
  serverCert.validity.notAfter.setDate(serverCert.validity.notBefore.getDate() + 825);

  const serverAttrs = [
    { name: 'commonName', value: sslipDomain },
    { name: 'organizationName', value: 'Local Development' },
    { shortName: 'OU', value: 'Dev SSL' },
  ];
  serverCert.setSubject(serverAttrs);
  serverCert.setIssuer(caCertForge.subject.attributes);

  const altNames = [
    { type: 2, value: 'localhost' },
    { type: 2, value: sslipDomain },
    { type: 2, value: `*.${sslipDomain}` },
    { type: 2, value: '*.localhost' },
    { type: 7, ip: '127.0.0.1' },
  ];
  if (lanIp !== '127.0.0.1') {
    altNames.push({ type: 7, ip: lanIp });
  }

  serverCert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    { name: 'extKeyUsage', serverAuth: true, clientAuth: true },
    { name: 'subjectAltName', altNames },
    { name: 'subjectKeyIdentifier' },
  ]);

  serverCert.sign(caPrivateKeyForge, forge.md.sha256.create());

  const serverCertPem = forge.pki.certificateToPem(serverCert);
  const fullchainPem = `${serverCertPem}\n${caCertPem}`;

  fs.writeFileSync(serverKeyPath, serverKeyPair.privateKey, { mode: 0o600 });
  fs.writeFileSync(serverPemPath, serverCertPem);
  fs.writeFileSync(fullchainPath, fullchainPem);

  // Generate Java PKCS12 keystore
  const serverKeyForge = forge.pki.privateKeyFromPem(serverKeyPair.privateKey);
  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
    serverKeyForge,
    [serverCert, caCertForge],
    'changeit',
    { friendlyName: 'localssl', generateLocalKeyId: true }
  );
  const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
  fs.writeFileSync(keystoreP12Path, Buffer.from(p12Der, 'binary'));

  return {
    serverPem: serverPemPath,
    serverKey: serverKeyPath,
    fullchain: fullchainPath,
    keystoreP12: keystoreP12Path,
    outDir,
    sslipDomain,
  };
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

  // Built-in HTTP/WebSocket forwarding to the local dev server
  // (replaces the unmaintained http-proxy dependency).
  const proxyErrorBody = `Proxy Error: Could not connect to http://127.0.0.1:${targetPort}. Make sure your dev server is running!`;
  const handleProxyError = (res) => {
    if (res && !res.headersSent && res.writeHead) {
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end(proxyErrorBody);
    } else if (res && res.destroy) {
      res.destroy();
    }
  };
  const forwardedHeaders = (req) => {
    const headers = { ...req.headers };
    const remote = (req.socket && req.socket.remoteAddress) || '';
    const priorFor = req.headers['x-forwarded-for'];
    headers['x-forwarded-for'] = priorFor ? `${priorFor}, ${remote}` : remote;
    headers['x-forwarded-host'] = req.headers.host || '';
    headers['x-forwarded-proto'] = 'https';
    headers['x-forwarded-port'] = String(httpsPort);
    return headers;
  };
  const proxyWeb = (req, res) => {
    const proxyReq = http.request(
      { host: '127.0.0.1', port: targetPort, method: req.method, path: req.url, headers: forwardedHeaders(req) },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );
    proxyReq.on('error', () => handleProxyError(res));
    req.pipe(proxyReq);
  };
  const proxyWs = (req, socket, head) => {
    const upstream = net.connect(targetPort, '127.0.0.1', () => {
      const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
      for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
        const name = req.rawHeaders[i];
        if (/^x-forwarded-/i.test(name)) continue; // re-added below
        lines.push(`${name}: ${req.rawHeaders[i + 1]}`);
      }
      const remote = socket.remoteAddress || '';
      const priorFor = req.headers['x-forwarded-for'];
      lines.push(`X-Forwarded-For: ${priorFor ? `${priorFor}, ${remote}` : remote}`);
      lines.push(`X-Forwarded-Host: ${req.headers.host || ''}`);
      lines.push('X-Forwarded-Proto: https');
      lines.push(`X-Forwarded-Port: ${httpsPort}`);
      lines.push('', '');
      upstream.write(lines.join('\r\n'));
      if (head && head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
  };

  const server = https.createServer(
    {
      key: fs.readFileSync(certs.serverKey),
      cert: fs.readFileSync(certs.fullchain),
    },
    proxyWeb
  );

  server.on('upgrade', proxyWs);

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
