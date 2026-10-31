let sessionToken: Promise<string> | undefined;
export async function apiFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const method = (init?.method || 'GET').toUpperCase();
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) return fetch(input, init);
  sessionToken ||= fetch('/api/session-token').then(async response => {
    if (!response.ok) throw new Error('Local session token unavailable. Reload the dashboard.');
    return (await response.json() as { token: string }).token;
  }).catch(error => { sessionToken = undefined; throw error; });
  const headers = new Headers(init?.headers);
  headers.set('X-ToolShield-Token', await sessionToken);
  const response = await fetch(input, { ...init, headers });
  if (response.status === 403) sessionToken = undefined;
  return response;
}
