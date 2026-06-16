const express = require('express');
const fs = require('fs/promises');
const path = require('path');
const { fetchHeaders } = require('./scanner/fetchHeaders');
const { analyzeHeaders, SECURITY_HEADERS } = require('./scanner/analyzeHeaders');
const { calculateScore } = require('./scanner/scoreCalculator');

const DEFAULT_PORT = Number(process.env.PORT) || 3000;
const REPORT_PATH = path.join(__dirname, 'reports', 'report.json');

function normalizeUrl(input) {
  if (!input || typeof input !== 'string') {
    throw new Error('A target URL is required.');
  }

  const trimmed = input.trim();
  let parsed;

  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid URL. Include a valid http:// or https:// website URL.');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Invalid URL. Only HTTP and HTTPS URLs are supported.');
  }

  return parsed.toString();
}

async function writeJsonReport(report) {
  await fs.mkdir(path.dirname(REPORT_PATH), { recursive: true });
  await fs.writeFile(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
}

function buildReport(target, fetchResult) {
  const analysis = analyzeHeaders(fetchResult.headers);
  const score = calculateScore(analysis);
  const recommendations = SECURITY_HEADERS
    .filter((header) => !analysis[header.key].present)
    .map((header) => header.recommendation);

  return {
    target,
    finalUrl: fetchResult.finalUrl,
    https: fetchResult.usesHttps,
    redirected: fetchResult.redirected,
    status: fetchResult.status,
    score,
    headers: Object.fromEntries(
      SECURITY_HEADERS.map((header) => [header.key, analysis[header.key].present])
    ),
    details: analysis,
    recommendations
  };
}

async function scanWebsite(inputUrl) {
  const target = normalizeUrl(inputUrl);
  const fetchResult = await fetchHeaders(target);
  const report = buildReport(target, fetchResult);
  await writeJsonReport(report);
  return report;
}

function formatCliReport(report) {
  const lines = [
    '===================================',
    'Security Header Scan Report',
    '===================================',
    '',
    `Target: ${report.target}`,
    `Final URL: ${report.finalUrl}`,
    `HTTPS: ${report.https ? 'Yes' : 'No'}`,
    `Redirected: ${report.redirected ? 'Yes' : 'No'}`,
    `HTTP Status: ${report.status}`,
    ''
  ];

  for (const header of SECURITY_HEADERS) {
    const present = report.headers[header.key];
    lines.push(`${present ? '✓' : '✗'} ${header.displayName}`);
  }

  lines.push('', `Security Score: ${report.score}/100`, '', 'Recommendations:');

  if (report.recommendations.length === 0) {
    lines.push('- No missing security headers detected.');
  } else {
    for (const recommendation of report.recommendations) {
      lines.push(`- ${recommendation}`);
    }
  }

  lines.push('', `JSON report saved to: ${path.relative(process.cwd(), REPORT_PATH)}`);
  return lines.join('\n');
}

function mapError(error) {
  const code = error.code || error.cause?.code;

  if (error.message.startsWith('Invalid URL') || error.message.includes('required')) {
    return error.message;
  }

  if (code === 'ECONNABORTED' || error.message.toLowerCase().includes('timeout')) {
    return 'Request timed out. The website did not respond quickly enough.';
  }

  if (code === 'ECONNREFUSED') {
    return 'Connection refused. The target server rejected the connection.';
  }

  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return 'DNS resolution failed. Check that the domain name exists and is reachable.';
  }

  if (error.response) {
    return `Website returned HTTP ${error.response.status}. Unable to complete a successful scan.`;
  }

  return 'Website unavailable or unreachable. Check the URL and network connection.';
}

function renderWebPage(result, error, target = '') {
  const headerRows = result
    ? SECURITY_HEADERS.map((header) => {
        const present = result.headers[header.key];
        return `<tr><td>${header.displayName}</td><td class="${present ? 'ok' : 'missing'}">${present ? 'Present' : 'Missing'}</td></tr>`;
      }).join('')
    : '';

  const recommendations = result
    ? result.recommendations.map((item) => `<li>${item}</li>`).join('') || '<li>No missing security headers detected.</li>'
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Security Header Scanner</title>
  <style>
    body { margin: 0; font-family: Arial, sans-serif; color: #17202a; background: #f5f7fa; }
    main { max-width: 920px; margin: 0 auto; padding: 32px 20px; }
    h1 { margin: 0 0 18px; font-size: 32px; }
    form { display: flex; gap: 10px; margin-bottom: 24px; }
    input { flex: 1; padding: 12px; border: 1px solid #aeb6bf; border-radius: 6px; font-size: 16px; }
    button { padding: 12px 18px; border: 0; border-radius: 6px; background: #1f6feb; color: white; font-weight: 700; cursor: pointer; }
    section { background: white; border: 1px solid #d8dee4; border-radius: 8px; padding: 20px; margin-top: 16px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { padding: 10px; border-bottom: 1px solid #e5e7eb; text-align: left; }
    .ok { color: #116329; font-weight: 700; }
    .missing, .error { color: #b42318; font-weight: 700; }
    .score { font-size: 28px; font-weight: 800; }
  </style>
</head>
<body>
  <main>
    <h1>Security Header Scanner</h1>
    <form method="get" action="/scan">
      <input name="url" value="${escapeHtml(target)}" placeholder="https://example.com" aria-label="Website URL" required>
      <button type="submit">Scan</button>
    </form>
    ${error ? `<section><p class="error">${escapeHtml(error)}</p></section>` : ''}
    ${result ? `<section>
      <p><strong>Target:</strong> ${escapeHtml(result.target)}</p>
      <p><strong>Final URL:</strong> ${escapeHtml(result.finalUrl)}</p>
      <p><strong>HTTPS:</strong> ${result.https ? 'Yes' : 'No'} &nbsp; <strong>Redirected:</strong> ${result.redirected ? 'Yes' : 'No'} &nbsp; <strong>Status:</strong> ${result.status}</p>
      <p class="score">Security Score: ${result.score}/100</p>
      <table>
        <thead><tr><th>Header</th><th>Status</th></tr></thead>
        <tbody>${headerRows}</tbody>
      </table>
    </section>
    <section>
      <h2>Recommendations</h2>
      <ul>${recommendations}</ul>
    </section>` : ''}
  </main>
</body>
</html>`;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function startServer() {
  const app = express();

  app.get('/', (_req, res) => {
    res.type('html').send(renderWebPage(null, null));
  });

  app.get('/scan', async (req, res) => {
    const target = req.query.url || '';

    try {
      const report = await scanWebsite(target);
      res.type('html').send(renderWebPage(report, null, target));
    } catch (error) {
      res.status(400).type('html').send(renderWebPage(null, mapError(error), target));
    }
  });

  app.listen(DEFAULT_PORT, () => {
    console.log(`Security Header Scanner web interface running at http://localhost:${DEFAULT_PORT}`);
  });
}

async function runCli() {
  const [, , firstArg] = process.argv;

  if (firstArg === '--server') {
    startServer();
    return;
  }

  if (!firstArg || firstArg === '--help' || firstArg === '-h') {
    console.log('Usage: node index.js https://example.com');
    console.log('Optional web interface: node index.js --server');
    return;
  }

  try {
    const report = await scanWebsite(firstArg);
    console.log(formatCliReport(report));
  } catch (error) {
    console.error(`Error: ${mapError(error)}`);
    process.exitCode = 1;
  }
}

if (require.main === module) {
  runCli();
}

module.exports = {
  normalizeUrl,
  scanWebsite,
  formatCliReport,
  mapError
};
