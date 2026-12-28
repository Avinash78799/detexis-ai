const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');

const source = readFileSync(join(__dirname,'../backend/app/static/analyze.js'),'utf8');
const review = runInNewContext(source.slice(source.indexOf('function projectFindings'),
  source.indexOf('function setupHunter')) + '\nprojectFindings');
const known = new Set(['CVE-2024-12345']);

test('pip-audit uses exact identifiers and sorts known exploitation first', () => {
  const rows = review({dependencies:[{name:'fixture',vulns:[
    {id:'CVE-2024-123456'}, {id:'PYSEC-1',aliases:['CVE-2024-12345'],fix_versions:['2.0']}
  ]}]},known);
  assert.equal(rows[0].priority,'CVE-2024-12345');
  assert.match(rows[0].fix,/2.0/);
  assert.equal(rows[1].priority,undefined);
});
test('npm, Ruff and pytest reports identify remediation work', () => {
  const rows = review({auditReportVersion:2,vulnerabilities:{one:{name:'pkg',
    severity:'high',via:[{title:'CVE-2024-12345'}],range:'<1.0'}}},known);
  assert.equal(rows[0].priority,'CVE-2024-12345');
  assert.equal(review([{filename:'src/main.py',location:{row:9},code:'F401',message:'unused'}],known)[0].name,'main.py');
  assert.equal(review({exitcode:1,summary:{},tests:[{outcome:'failed',nodeid:'test_auth'},
    {outcome:'passed',nodeid:'test_valid'}]},known).length,1);
  assert.throws(() => review({unknown:[]},known));
});
