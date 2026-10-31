// Trusted probe for the accepted Node launcher; no candidate code or inputs.
process.stdout.write(JSON.stringify({uid: process.getuid(), epoch: Math.floor(Date.now()/1000),
  ci: process.env.CI === 'true', github_actions: process.env.GITHUB_ACTIONS === 'true'}) + '\n');
