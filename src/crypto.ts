const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

export const encodeUtf8 = (value: string) => new Uint8Array(encoder.encode(value))
export const decodeUtf8 = (value: BufferSource) => decoder.decode(value)

export async function importMasterKey(value: string | undefined): Promise<CryptoKey> {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) throw new Error('Invalid master key')
  const binary = atob(value)
  if (binary.length !== 32 || btoa(binary) !== value) throw new Error('Invalid master key')
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0))
  try {
    return await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
  } finally {
    bytes.fill(0)
  }
}

const gcm = (vault: string, name: string, version: number, iv: Uint8Array<ArrayBuffer>) => ({
  name: 'AES-GCM',
  iv,
  // Preserve existing ciphertext in default; other vaults have separate AAD domains.
  additionalData: encoder.encode(vault === 'default' ? `${name}|${version}` : `vaults:v1|${vault}|${name}|${version}`),
  tagLength: 128,
})

export async function encrypt(key: CryptoKey, vault: string, name: string, version: number, value: Uint8Array<ArrayBuffer>) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await crypto.subtle.encrypt(gcm(vault, name, version, iv), key, value)
  return { ciphertext, iv: iv.buffer }
}

export async function decrypt(
  key: CryptoKey, vault: string, name: string, version: number, ciphertext: Uint8Array<ArrayBuffer>, iv: Uint8Array<ArrayBuffer>,
): Promise<string> {
  if (iv.byteLength !== 12) throw new Error('Invalid record')
  const plaintext = await crypto.subtle.decrypt(gcm(vault, name, version, iv), key, ciphertext)
  return decoder.decode(plaintext)
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}
