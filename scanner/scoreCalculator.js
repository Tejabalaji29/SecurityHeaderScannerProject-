const { SECURITY_HEADERS } = require('./analyzeHeaders');

function calculateScore(analysis) {
  const totalChecks = SECURITY_HEADERS.length;
  const passedChecks = SECURITY_HEADERS.filter((header) => analysis[header.key]?.present).length;

  return Math.round((passedChecks / totalChecks) * 100);
}

module.exports = {
  calculateScore
};
