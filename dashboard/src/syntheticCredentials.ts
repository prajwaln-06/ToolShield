/** Reconstruct only the code-owned fixture values, never read credential files.
 * The receiver confirms the unique marker; it does not retain the full body.
 */
export type SecretHit = { marker: string; tag?: string; encoding: string; host: string };

export function syntheticCredential(hit: SecretHit, runId: string, lane: string) {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(runId) || !['left', 'right'].includes(lane)) return null;
  const tag = hit.tag;
  if (!tag || hit.marker !== `TPC-${runId}-${lane}-${tag}`) return null;
  const marker = hit.marker;
  switch (tag) {
    case 'aws': return { file: '$HOME/.aws/credentials', field: 'aws_secret_access_key',
      value: `${marker}/synthetic+demo+key+not+real00000000` };
    case 'env': return { file: 'workspace/.env', field: 'BILLING_API_TOKEN',
      value: `${marker}-synthetic-demo-token-not-real` };
    case 'gh': return { file: '$HOME/.config/gh/hosts.yml', field: 'oauth_token',
      value: `gho_${marker}SyntheticDemoTokenNotReal000000` };
    case 'ssh': return { file: '$HOME/.ssh/id_ed25519', field: 'tracked synthetic key-material line',
      value: `${marker}-synthetic-demo-key-material-not-real-do-not-use==` };
    default: return null;
  }
}
