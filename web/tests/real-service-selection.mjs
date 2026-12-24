// Playwright matches grep against the project, file and test title.
const renewalPermissionTitles = ['real-desktop', 'real-mobile'].map(
  (project) => `${project} private-ca-renewal-permissions.real.spec.ts Standalone PKI renewal permissions use live authorization`
);

function grepExpressions(args) {
  const expressions = {};
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    const match = argument.match(/^(--grep(?:-invert)?)(?:=(.*))?$/s);
    if (!match) continue;
    const value = match[2] ?? args[++index];
    if (value === undefined) throw new Error('Missing Playwright grep expression.');
    if (!value) {
      expressions[match[1]] = undefined;
      continue;
    }
    const literal = value.match(/^\/(.*)\/([gi]*)$/);
    expressions[match[1]] = literal ? new RegExp(literal[1], literal[2]) : new RegExp(value, 'gi');
  }
  return expressions;
}

function matches(expression, title) {
  if (!expression) return false;
  expression.lastIndex = 0;
  return expression.test(title);
}

/** Return whether at least one project will run the isolated permissions test. */
export function selectsRenewalPermissions(args) {
  const expressions = grepExpressions(args);
  return renewalPermissionTitles.some((title) => (
    (!expressions['--grep'] || matches(expressions['--grep'], title))
    && !matches(expressions['--grep-invert'], title)
  ));
}
