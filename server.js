'use strict';

const { readFile } = require('node:fs/promises');
const { createServer } = require('node:http');
const { join } = require('node:path');

const contentTypes = new Map([
  ['/index.html', 'text/html; charset=utf-8'],
  ['/login.html', 'text/html; charset=utf-8'],
  ['/conta.html', 'text/html; charset=utf-8'],
  ['/styles.css', 'text/css; charset=utf-8'],
  ['/auth.css', 'text/css; charset=utf-8'],
  ['/app.js', 'text/javascript; charset=utf-8'],
  ['/auth.js', 'text/javascript; charset=utf-8']
]);

const host = '127.0.0.1';
const port = Number(process.env.PORT ?? 3000);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  console.error('Defina PORT com um número inteiro de 0 a 65535.');
  process.exit(1);
}

const server = createServer(async (request, response) => {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    response.writeHead(405, { Allow: 'GET, HEAD' });
    response.end();
    return;
  }

  const path = request.url.split('?')[0];
  const asset = path === '/' ? '/index.html' : path;
  const contentType = contentTypes.get(asset);
  if (!contentType) {
    response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('Página não encontrada.');
    return;
  }

  try {
    const contents = await readFile(join(__dirname, asset.slice(1)));
    response.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': contents.length,
      'X-Content-Type-Options': 'nosniff'
    });
    response.end(request.method === 'HEAD' ? undefined : contents);
  } catch (error) {
    console.error('Falha ao ler o arquivo do StockLab:', error.message);
    response.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('O StockLab não conseguiu carregar este arquivo.');
  }
});

server.on('error', error => {
  console.error(`Não foi possível iniciar o StockLab em ${host}:${port}. ${error.message}`);
  process.exitCode = 1;
});

server.listen(port, host, () => {
  console.log(`StockLab disponível em http://${host}:${server.address().port}`);
});
