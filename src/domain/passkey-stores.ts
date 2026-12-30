/** Where a passkey is kept, by its maker's id, in the words its owner knows. */

/**
 * Windows Hello's maker ids. The one store known not to lock a key: asked for
 * its lock, it fails the whole prompt, which the browser reports as a cancel
 * (measured on Windows 11 in Edge and Chrome, PEEKS-1).
 */
export const WINDOWS_HELLO = [
  '08987058-cadc-4b81-b6e1-30de50dcbe96',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2',
]

const STORES: Record<string, string> = {
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google Password Manager',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'iCloud Keychain',
  'd3452668-01fd-4c12-926c-83a4204853aa': 'Microsoft Password Manager',
  'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
  'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
  ...Object.fromEntries(WINDOWS_HELLO.map((id) => [id, 'Windows Hello'])),
}

export const passkeyStore = (aaguid: string | null): string | null =>
  (aaguid && STORES[aaguid]) || null
