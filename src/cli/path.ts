function getEnvValue(env: NodeJS.ProcessEnv, name: string) {
  const entry = Object.entries(env).find(([key]) => key.toUpperCase() === name.toUpperCase())
  return entry?.[1]
}

export function expandExecutablePath(input: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  let unresolved = false
  const value = input.replace(/%([^%]+)%/g, (_, name: string) => {
    const replacement = getEnvValue(env, name)
    if (replacement === undefined) unresolved = true
    return replacement || ''
  }).trim()
  return unresolved || !value ? undefined : value
}
