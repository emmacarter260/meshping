// meshping — connectivity check service
// Serves a small status page, a JSON status endpoint that reports the
// service's outbound IP, and a WebSocket echo endpoint for link checks.
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;

function fetchOutboundIp(cb) {
  const req = https.get('https://api.ipify.org?format=json', (res) => {
    let data = '';
    res.on('data', (c) => (data += c));
    res.on('end', () => {
      try {
        cb(null, JSON.parse(data).ip);
      } catch (e) {
        cb(e);
      }
    });
  });
  req.on('error', cb);
  req.setTimeout(5000, () => req.destroy(new Error('timeout')));
}

const server = http.createServer((req, res) => {
  if (req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (req.url === '/api/status') {
    fetchOutboundIp((err, ip) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          service: 'meshping',
          outboundIp: err ? null : ip,
          error: err ? String(err.message || err) : null,
          time: new Date().toISOString(),
        })
      );
    });
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(
    '<!doctype html><title>meshping</title><h1>meshping</h1><p>connectivity check service — running</p>'
  );
});

// Minimal WebSocket echo (RFC 6455, no dependencies)
server.on('upgrade', (req, socket) => {
  if (req.url !== '/api/live') {
    socket.destroy();
    return;
  }
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      'Sec-WebSocket-Accept: ' +
      accept +
      '\r\n\r\n'
  );
  let buf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        off = 10;
      }
      const maskOff = off;
      if (masked) off += 4;
      if (buf.length < off + len) return;
      let payload = buf.slice(off, off + len);
      if (masked) {
        const mask = buf.slice(maskOff, maskOff + 4);
        payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
      }
      buf = buf.slice(off + len);
      if (opcode === 0x8) {
        socket.end();
        return;
      }
      if (opcode === 0x9) {
        // ping -> pong
        socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload]));
        continue;
      }
      if (fin && (opcode === 0x1 || opcode === 0x2 || opcode === 0x0)) {
        const header = Buffer.from([0x81, payload.length]);
        socket.write(Buffer.concat([header, payload]));
      }
    }
  });
  socket.on('error', () => {});
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('meshping listening on ' + PORT);
});
