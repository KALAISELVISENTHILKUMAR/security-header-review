import { inspect, LIMIT } from './core.mjs';
const sample = "HTTP/2 200\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nContent-Security-Policy: default-src 'self'\n";
const rules = {
  review_hsts:['Strict-Transport-Security','A single positive max-age was found.','Set one positive max-age after confirming your HTTPS setup.'],
  review_nosniff:['X-Content-Type-Options','nosniff is set.','Check that the value is nosniff.'],
  review_csp:['Content-Security-Policy','An enforcing header is present. Its policy was not evaluated.','Check for an enforcing Content-Security-Policy header. Report-only does not count.']
};
const id = name => document.getElementById(name);
const input = id('response'), file = id('capture'), results = id('checks'), status = id('status');
let revision = 0;
function show(label, state = '') {
  status.className = 'badge '+state;
  status.textContent = label;
}
function reset(label = 'Waiting for input') {
  results.replaceChildren();
  results.hidden = true;
  show(label);
}
function review() {
  ++revision;
  reset();
  try {
    const checks = inspect(input.value);
    const count = checks.filter(item=>!item.pass).length;
    show(count ? count + (count===1 ? ' check needs review' : ' checks need review') : 'Passed all 3 baseline checks', count ? 'stale' : 'fresh');
    for (const {rule,pass} of checks) {
      const li = document.createElement('li'), name = document.createElement('strong'), explanation = document.createElement('span');
      name.textContent = (pass ? 'Pass · ' : 'Review · ') + rules[rule][0];
      explanation.textContent = rules[rule][pass?1:2];
      li.append(name, explanation);
      results.append(li);
    }
    results.hidden = false;
  } catch (error) {
    show(error.message, 'error');
  }
}
id('check').addEventListener('click',review);
id('sample').addEventListener('click',()=>{file.value=''; input.value=sample; review();});
id('clear').addEventListener('click',()=>{++revision; file.value=''; input.value=''; reset(); input.focus();});
input.addEventListener('input',()=>{++revision; reset('Input changed. Ready to review.');});
file.addEventListener('change',async()=>{
  const item=file.files[0], active=++revision;
  if(!item) return;
  input.value='';
  reset('Reading file…');
  try {
    if(item.size>LIMIT) throw new Error('Choose a file of 128 KiB or less.');
    const contents = new TextDecoder('utf-8',{fatal:true}).decode(await item.arrayBuffer());
    if (active!==revision) return;
    input.value=contents;
    review();
  } catch (error) {
    if(active!==revision) return;
    show(error instanceof TypeError?'Choose a readable UTF-8 text file.':error.message,'error');
  } finally {
    if (file.files[0]===item) file.value='';
  }
});
