// Cases for pr-guard.mjs. hooks/pre-commit runs them; by hand: bun hooks/pr-guard.test.mjs
// The commands are only strings handed to decide(). The repos are throwaway ones under a fake home in the temp folder.
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Git sets GIT_DIR and more while it runs a commit hook. Left in place, they would point the throwaway repos' git at
// the real one.
for (const name of Object.keys(process.env)) if (name.startsWith('GIT_')) delete process.env[name];

// Bun reads the home folder once, at startup, so the cases run in a child that starts with a fake one.
if (!process.env.PR_GUARD_TEST_HOME) {
  const fake = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pr-guard-'))).replace(/\\/g, '/');
  const env = { ...process.env, HOME: fake, USERPROFILE: fake, PR_GUARD_TEST_HOME: fake };
  const run = spawnSync(process.execPath, [fileURLToPath(import.meta.url)], { env, stdio: 'inherit' });
  fs.rmSync(fake, { recursive: true, force: true, maxRetries: 3 });
  process.exit(run.status ?? 1);
}
const home = process.env.PR_GUARD_TEST_HOME;
const { decide } = await import('./pr-guard.mjs');

const git = (dir, ...args) =>
  execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'core.hooksPath=', ...args], { stdio: 'pipe' });

// a repo on `branch`; published: its remote already has main and master
function repo(name, branch = 'main', published = true) {
  const dir = `${home}/${name}`;
  fs.mkdirSync(dir, { recursive: true });
  git(dir, 'init', '-q', '-b', branch);
  fs.writeFileSync(`${dir}/.gitignore`, 'ignored/\n*.log\n');
  fs.writeFileSync(`${dir}/a.txt`, 'a');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'init');
  if (published) for (const b of ['main', 'master']) git(dir, 'update-ref', `refs/remotes/origin/${b}`, 'HEAD');
  return dir;
}

let bad = 0;
let count = 0;
const check = (want, tool_name, tool_input, cwd) => {
  count++;
  const got = decide({ tool_name, tool_input, cwd });
  if (got.decision === want && (want === 'allow' || /pull request/.test(got.reason))) return;
  bad++;
  console.log(`FAIL want ${want} got ${got.decision} (${tool_name} in ${path.basename(cwd)}): ${JSON.stringify(tool_input).slice(0, 200)}`);
};
const both = (want, cwd, commands) => { for (const c of commands) for (const t of ['Bash', 'PowerShell']) check(want, t, { command: c }, cwd); };

try {
  const main = repo('main');
  for (const b of ['feat', 'feat2']) git(main, 'branch', b);
  const master = repo('master', 'master');
  const packed = repo('packed');
  git(packed, 'pack-refs', '--all');
  const feat = repo('feat', 'feat');
  const local = repo('local', 'main', false);
  const config = repo('.claude');
  const nested = repo('.claude/plugins/x');
  const plain = `${home}/plain`;
  fs.mkdirSync(plain);
  const tree = `${home}/tree`;
  git(main, 'worktree', 'add', '-q', '-b', 'wt', tree);
  const detached = repo('detached');
  git(detached, 'checkout', '-q', '--detach');

  // ---------- edit tools ----------
  for (const dir of [main, master, packed, nested]) {
    check('deny', 'Edit', { file_path: `${dir}/a.txt` }, plain);
    check('deny', 'Write', { file_path: `${dir}/new/deep/b.txt` }, plain);
  }
  check('deny', 'Write', { file_path: 'b.txt' }, main);
  check('deny', 'MultiEdit', { file_path: main.replace(/\//g, '\\') + '\\a.txt' }, plain);
  check('deny', 'NotebookEdit', { notebook_path: `${main}/n.ipynb` }, plain);
  check('deny', 'ast_grep_replace', { path: main, dryRun: false }, plain);
  check('allow', 'ast_grep_replace', { path: main }, plain);
  check('allow', 'Read', { file_path: `${main}/a.txt` }, main);
  // a branch, a worktree, a detached head, a repo with no published main, no repo, the exempt config folder
  for (const dir of [feat, tree, detached, local, plain, config]) check('allow', 'Write', { file_path: `${dir}/a.txt` }, dir);
  // what no pull request could carry
  check('allow', 'Write', { file_path: `${main}/ignored/x` }, main);
  check('allow', 'Write', { file_path: `${main}/.git/info/exclude` }, main);

  // ---------- git on main ----------
  both('deny', main, [
    'git commit -m x',
    'git add -A && git commit -m x',
    'git -c a.b=c commit -m x',
    'git commit --amend --no-edit',
    'git merge feat',
    'git cherry-pick abc',
    'git revert HEAD',
    'git am x.patch',
    'git apply x.patch',
    'git rm a.txt',
    'git mv a.txt b.txt',
    'git push',
    'git push origin',
    'git push -u origin HEAD',
    'git push origin main',
    'git push origin feat:main',
    'git push origin +main',
    'git push origin :main',
    'git push --force-with-lease origin refs/heads/main',
    'git push --all',
    'git push --mirror',
    'git switch feat && git switch main && git commit -m x',
    'bash -c "git commit -m x"',
    '(cd ../feat); git commit -m x',
  ]);
  both('allow', main, [
    'git status',
    'git pull',
    'git pull --ff-only origin main',
    'git merge --ff-only origin/main',
    'git merge --abort',
    'git fetch && git log',
    'git push origin feat',
    'git push origin --tags',
    'git push origin v1.0',
    'git push --dry-run origin main',
    'git push origin --delete feat',
    'git apply --check x.patch',
    'git switch -c new && git add -A && git commit -m x && git push -u origin HEAD',
    'git checkout -b new; echo x > a.txt',
    'git checkout feat && git commit -m x',
    'git worktree add ../wt2 -b n && cd ../wt2 && echo x > a.txt && git commit -m x',
    'git worktree add -b n wt3 && git -C wt3 commit -m x',
    `cd ${feat} && git commit -m x`,
    `git -C ${feat} commit -m x`,
    'gh pr create --fill',
    'gh pr merge 1 --squash',
    'echo "git commit -m x"',
  ]);
  both('deny', feat, ['git push origin main', 'git push origin HEAD:main', `cd ${main} && git commit -m x`, `git -C ${main} commit -m x`, 'git switch main && git commit -m x']);
  both('allow', feat, ['git commit -m x', 'git push', 'git push -u origin feat', 'git merge main', 'echo x > a.txt']);
  both('allow', local, ['git commit -m x', 'git push -u origin main', 'echo x > a.txt']);
  both('allow', config, ['git commit -m x', 'git push', 'echo x > a.txt']);
  both('allow', plain, ['git commit -m x', 'echo x > a.txt']);

  // ---------- files written by shell ----------
  both('deny', main, [
    'echo x > a.txt',
    'echo x >> new.txt',
    'echo x | tee a.txt',
    "sed -i 's/a/b/' a.txt",
    'cp /tmp/x a.txt',
    'mv a.txt b.txt',
    'rm a.txt',
    'touch new.txt',
    'Set-Content -Path a.txt -Value x',
    '"x" | Out-File -Encoding utf8 a.txt',
    'Remove-Item a.txt -ErrorAction SilentlyContinue',
    'Copy-Item C:/tmp/x -Destination a.txt',
    "cat > a.txt <<'EOF'\nx\nEOF",
  ]);
  both('allow', main, [
    'ls > /dev/null',
    'ls 2>&1',
    'ls 2>$null',
    'ls > out.log',
    'echo x > ignored/y',
    `cp a.txt ${plain}/a.txt`,
    `Copy-Item a.txt ${plain} -ErrorAction Stop`,
    `sed -i 's/a/b/' ${plain}/a.txt`,
    "sed -n '1p' a.txt",
    'rm -rf ignored',
    'rm stray.tmp',
    'echo x > "$OUT"',
    'cat a.txt',
  ]);
  check('deny', 'Monitor', { command: 'git commit -m x' }, main);

  // ---------- forms found in review ----------
  let reftable = true;
  try { execFileSync('git', ['init', '-q', '-b', 'main', '--ref-format=reftable', home + '/rt'], { stdio: 'pipe' }); } catch { reftable = false; }
  const W = (p) => p.replace(/\//g, '\\');
  const slashC = main.replace(/^([a-z]):/i, (_, d) => '/' + d.toLowerCase());
  const odd = repo('100% r');
  const sub = main + '/src';
  fs.mkdirSync(sub);
  fs.writeFileSync(sub + '/b.ts', 'b');
  fs.writeFileSync(main + '/gone.txt', 'g');
  git(main, 'add', 'src', 'gone.txt'); git(main, 'commit', '-qm', 'src');
  fs.rmSync(main + '/gone.txt'); // tracked, and missing on disk

  const back = repo('back', 'feat'); // its previous branch is a feature
  git(back, 'switch', '-q', '-c', 'main');
  both('allow', main, [
    'git worktree add -b n .wt/n main && cd .wt/n && git commit -m x',
    'git worktree add --detach wtd main && git -C wtd commit -m x',
    'pushd ' + feat + ' && git commit -m x; popd',
    'cd ' + slashC + ' && git switch -c n && echo x > ' + main + '/a.txt',
    'git -C ' + slashC + ' switch -c n && git commit -m x',
    'gh pr checkout 5 && git commit -m x',
    'truncate -s 0 ' + plain + '/a', 'touch -d yesterday ' + plain + '/a',
    'New-Item -Path ' + plain + ' -Name foo.txt', 'Rename-Item ' + plain + '/a.txt b.txt', 'Rename-Item ' + plain + '/a.txt -NewName b.txt',
    'ls | Tee-Object -Variable v', 'Out-File -Width 200 ' + plain + '/x',
    "sed -i 's|a.*|b|' " + plain + '/a.txt', "sed -i -e 's/a/b/' " + plain + '/a.txt',
    'git cherry-pick --skip', 'git am --show-current-patch', 'git rm -n a.txt', 'git commit --help', 'git merge origin/main',
    'git checkout -bnew && git commit -m x', 'git branch -m feat9 && git commit -m x', 'git stash branch n && git commit -m x',
    'mv stray.tmp ' + plain + '/', 'New-Item -ItemType Directory newdir',
    'mkdir n1 && cd n1 && git init && git add . && git commit -m x',
    'find ' + plain + " -name '*.txt' | xargs rm", "find . -name '*.pyc' -delete", "find . -name '*.log' -exec rm {} \\;", 'cat list | xargs rm',
    'cd "$X" && git commit -m x',
  ]);
  both('deny', main, [
    "find . -name '*.ts' -exec sed -i s/a/b/ {} +", "find . -name '*.txt' -exec rm {} \\;", 'find . -delete', 'git ls-files | xargs rm',
    'grep -rl a src | xargs sed -i s/a/b/g', 'rm *.txt',
    '(cd ' + feat + ' && echo x > a.txt); echo x > a.txt',
    'cd "$X"; cd ' + main + '; git commit -m x', 'cd "$X"; git -C ' + main + ' commit -m x', 'cd "$X"; echo x > ' + main + '/a.txt',
    'cd "$(git rev-parse --show-toplevel)" && git commit -m x',
    'pushd ' + feat + '; git status; popd; git commit -m x', 'cd ' + feat + '; cd -; git commit -m x',
    'git switch feat2 && git switch - && git commit -m x',
    'git checkout gone.txt && git commit -m x', 'git commit -n -m x',
    'git push origin heads/main', 'git push origin "refs/heads/*"', 'git push origin :',
    'git worktree add wm main && git commit -m x', 'git init && git commit -m x',
    'echo x > "$PWD/a.txt"',
  ]);
  both('allow', feat, ['pushd ' + main + ' && git pull && popd && git commit -m x']);
  both('allow', back, ['git switch - && git commit -m x']);
  both('deny', odd, ['git commit -m x', 'echo x > a.txt']);
  check('deny', 'Edit', { file_path: 'a.txt' }, odd);
  check('deny', 'Edit', { file_path: slashC + '/a.txt' }, plain);
  check('deny', 'PowerShell', { command: 'Remove-Item a.txt,stray.txt' }, main);
  check('deny', 'PowerShell', { command: 'Get-ChildItem *.txt | Remove-Item' }, main);
  check('allow', 'PowerShell', { command: 'Get-ChildItem *.tmp | Remove-Item' }, main);
  for (const t of ['PowerShell', 'Monitor']) {
    check('allow', t, { command: 'cd ' + W(feat) + '; git commit -m x' }, main);
    check('allow', t, { command: 'Set-Content ' + W(plain) + '\\q.txt hi' }, main);
    check('deny', t, { command: 'cd ' + W(main) + '; git commit -m x' }, feat);
  }
  // ---------- forms found in the second review ----------
  fs.writeFileSync(main + '/deep.md', 'd');
  git(main, 'add', 'deep.md'); git(main, 'commit', '-qm', 'deep'); git(main, 'tag', 'v1.0');
  both('deny', main, [
    'git checkout . && git commit -am x', 'git checkout ./; echo x > a.txt', 'git checkout src; git commit -m x',
    "sed -i --expression='s/a/b/' a.txt", 'sed -i -es/a/b/ a.txt',
    'git merge origin/main feat2', 'git merge -m origin/main feat2', 'git commit -m "-h"',
    'constructor x; echo x > a.txt',
    'git grep -l a | xargs sed -i s/a/b/', 'git diff --name-only | xargs rm',
    "find . ! -name '*.log' -delete", "find . -name '*.log' -o -name '*.txt' -delete", "find . \\( -name '*.log' -o -name '*.txt' \\) -exec rm {} +",
    "find . -iname '*.TXT' -delete",
    'rg -l a -t ts | xargs sed -i s/a/b/', 'cd "$(git rev-parse --show-toplevel)/src" && git commit -m x',
    'rm -rf *', 'rm -rf src', 'ln -s ' + plain + '/q.txt',
  ]);
  both('deny', feat, ['git --git-dir=' + main + '/.git commit -m x', 'git --git-dir ' + main + '/.git commit -m x']);
  both('allow', main, [
    'git checkout --track origin/rfeat && git commit -m x', 'git checkout -t origin/rfeat && git commit -m x',
    'git fetch origin feat9 && git checkout feat9 && git commit -m x', 'git branch n9 && git checkout n9 && git commit -m x',
    'git checkout v1.0 && echo x > a.txt', 'git checkout origin/main && echo x > a.txt', 'git checkout HEAD~1 && echo x > a.txt',
    'ls ' + plain + ' | grep foo | xargs rm', 'find ' + plain + " -name '*.txt' | xargs grep -l foo | xargs sed -i s/a/b/",
    "find . -name '*.pyc' | grep -v venv | xargs rm", 'rg --files ' + plain + ' | xargs rm',
    'git ls-files --others --exclude-standard | xargs rm', 'find . -type d -empty -delete', 'rm -f *.ts',
  ]);
  check('deny', 'PowerShell', { command: 'Get-ChildItem -Recurse -Include *.txt -ErrorAction SilentlyContinue | Remove-Item' }, main);
  check('deny', 'PowerShell', { command: 'gci src | Move-Item -Destination ' + W(plain) }, main);
  for (const t of ['Bash', 'Monitor']) for (const c of [
    'until (( n > 5 )); do sleep 1; done', '[[ $a =~ x && $b > c ]] && ls', '(( $(echo $(ls | wc -l)) > 5 )) && ls', 'echo "$(( a > b ))"', 'gh pr create --body "say \\"a > b\\" now"',
  ]) check('allow', t, { command: c }, main);
  // PowerShell ends the command at the first \;
  check('deny', 'Bash', { command: "find . -name '*.txt' -exec grep -q a {} \\; -exec rm {} \\;" }, main);
  for (const c of ['[[ -f a.txt ]] && echo x > a.txt', '[[ $a > b ]]; git commit -m x', '((cd src) && git commit -m x)', '(( n > 5 )) && git commit -m x']) check('deny', 'Bash', { command: c }, main);
  {
    const refs = repo('refs');
    fs.appendFileSync(refs + '/.git/packed-refs', Array.from({ length: 30_000 }, (_, i) => 'a'.repeat(40) + ' refs/tags/t' + i + '\n').join(''));
    for (const dir of [refs, ...(fs.existsSync(home + '/rt') ? [home + '/rt'] : [])]) {
      const many = performance.now();
      const outside = Array.from({ length: 60 }, (_, i) => 'echo x > .git/x' + i).join('; ');
      check('allow', 'Bash', { command: outside }, dir);
      check('allow', 'Bash', { command: 'rm ' + Array.from({ length: 60 }, (_, i) => 'stray' + i).join(' ') }, dir);
      count++;
      if (performance.now() - many > 1500) { bad++; console.log('FAIL slow in ' + path.basename(dir) + ': ' + Math.round(performance.now() - many) + ' ms'); }
    }
  }

  for (const c of ['if (( n > 5 )); then ls; fi', '[[ $a > b ]] && ls', 'echo $(( a > b ))']) check('allow', 'Bash', { command: c }, main);
  check('deny', 'Bash', { command: 'if (( n > 5 )); then echo x > a.txt; fi' }, main);
  if (reftable) {
    git(home + '/rt', 'commit', '-q', '--allow-empty', '-m', 'init');
    git(home + '/rt', 'update-ref', 'refs/remotes/origin/main', 'HEAD');
    both('deny', home + '/rt', ['git commit -m x']);
    check('deny', 'Write', { file_path: home + '/rt/a.txt' }, plain);
  } else console.log('note: this git has no reftable, two cases skipped');
  {
    const many = performance.now();
    check('allow', 'Bash', { command: Array.from({ length: 150 }, (_, i) => 'echo x > ignored/' + i).join('; ') }, main);
    check('allow', 'Bash', { command: 'rm ' + Array.from({ length: 150 }, (_, i) => 'stray' + i).join(' ') }, main);
    count++;
    if (performance.now() - many > 2000) { bad++; console.log('FAIL slow on many paths: ' + Math.round(performance.now() - many) + ' ms'); }
  }

  // ---------- odd input ----------
  for (const input of [{}, { tool_name: 'Bash', tool_input: {} }, { tool_name: 'Edit', tool_input: {} }]) {
    count++;
    if (decide(input).decision !== 'allow') { bad++; console.log('FAIL want allow: ' + JSON.stringify(input)); }
  }
  const from = performance.now();
  both('allow', plain, ['echo x > a.txt; '.repeat(10_000), 'git status | '.repeat(15_000)]);
  count++;
  if (performance.now() - from > 5000) { bad++; console.log(`FAIL slow: ${Math.round(performance.now() - from)} ms`); }
} finally {
  // the parent removes the fake home
}

console.log(`pr-guard: ${count} cases, ${bad} failures`);
process.exit(bad ? 1 : 0);
