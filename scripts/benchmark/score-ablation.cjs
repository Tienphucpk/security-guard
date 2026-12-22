const fs = require('node:fs');
const { normalizeText } = require('../../web-app/src/services/requestNormalizer');
const { evaluateAdaptiveRisk } = require('../../web-app/src/services/adaptiveScorer');

const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
let results;
switch (process.argv[2]) {
  case 'normalize':
    results = payload.map(normalizeText);
    break;
  case 'score':
    results = payload.map(({ rules, ml }) => [null, ml].map(mlResult => {
      const result = evaluateAdaptiveRisk({
        ruleDetections: rules,
        mlResult,
        monitoringMode: 'ENFORCE'
      });
      return { action: result.decision, risk: result.riskScore };
    }));
    break;
  default:
    throw new Error('Expected normalize or score');
}
process.stdout.write(JSON.stringify(results));
