export async function checkHealth(url = "http://127.0.0.1:31346/healthz"): Promise<boolean> {
  try {
    const res = await fetch(url);
    return res.ok;
  } catch {
    return false;
  }
}

if (import.meta.main) {
  const urlIdx = process.argv.indexOf("--url");
  const url = urlIdx >= 0 && process.argv[urlIdx + 1] ? process.argv[urlIdx + 1] : undefined;
  const ok = await checkHealth(url);
  process.exit(ok ? 0 : 1);
}
