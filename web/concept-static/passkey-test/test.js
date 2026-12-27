/**
 * Can a new passkey lock a key as it is saved? (the prototype's first probe, f909638b)
 *
 * It lives at the prototype's preview address, never at estiva.app: a browser
 * offers a passkey only on the domain it was made for, so nothing here can ask
 * a real Estiva passkey for its lock or read what the signer keeps. The key it
 * locks is made up on the page, and no result leaves the page by itself.
 *
 * "Prompts" counts how often the page asked the device for a passkey before
 * the key was locked. The check afterwards is the test's own and not counted.
 */
const NAME = 'Estiva passkey test'
const rpId = location.hostname
const utf8 = (text) => new TextEncoder().encode(text)
const SALT = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8('estiva passkey test v1')))
const INFO = utf8('estiva passkey test lock')

const STORES = {
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google Password Manager',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'iCloud Keychain',
  'd3452668-01fd-4c12-926c-83a4204853aa': 'Edge password manager',
  '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
  'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
  'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
}

const random = (n) => crypto.getRandomValues(new Uint8Array(n))
const same = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i])

function storeOf(response) {
  const data = new Uint8Array(response.getAuthenticatorData?.() ?? new ArrayBuffer(0))
  if (data.length < 53) return 'store unknown'
  const hex = [...data.slice(37, 53)].map((b) => b.toString(16).padStart(2, '0')).join('')
  const id = hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')
  return STORES[id] ?? `store ${id}`
}

function browser() {
  const ua = navigator.userAgent
  const systems = [
    ['Android', /Android/],
    ['iPhone', /iPhone|iPad/],
    ['Windows', /Windows/],
    ['Mac', /Mac OS X/],
  ]
  const names = [
    ['Edge', /Edg\/(\d+)/],
    ['Chrome', /(?:CriOS|Chrome)\/(\d+)/],
    ['Firefox', /Firefox\/(\d+)/],
    ['Safari', /Version\/([\d.]+)/],
  ]
  const os = systems.find(([, re]) => re.test(ua))?.[0] ?? 'Linux'
  const found = names.find(([, re]) => re.test(ua))
  return `${os}, ${found ? `${found[0]} ${ua.match(found[1])[1]}` : 'browser unknown'}`
}

async function aes(secret) {
  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
  const how = { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: INFO }
  return crypto.subtle.deriveKey(how, base, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ])
}
async function lock(secret, key) {
  const iv = random(12)
  return {
    iv,
    sealed: await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aes(secret), key),
  }
}
async function unlock(secret, locked) {
  try {
    const opened = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: locked.iv },
      await aes(secret),
      locked.sealed,
    )
    return new Uint8Array(opened)
  } catch {
    return undefined
  }
}

const lockFrom = (credential) => {
  const first = credential.getClientExtensionResults().prf?.results?.first
  return first ? new Uint8Array(first) : undefined
}

/** The same options Estiva ID gives a new passkey (`AUTHENTICATOR_SELECTION`), under this page's own domain. */
const create = (prf) =>
  navigator.credentials.create({
    publicKey: {
      challenge: random(32),
      rp: { id: rpId, name: NAME },
      user: { id: random(16), name: NAME, displayName: `${NAME} (you can delete this)` },
      pubKeyCredParams: [-8, -7, -257].map((alg) => ({ type: 'public-key', alg })),
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'required',
      },
      attestation: 'none',
      extensions: { prf },
    },
  })

const ask = (run) =>
  navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      rpId,
      userVerification: 'required',
      allowCredentials: [
        {
          type: 'public-key',
          id: run.id,
          ...(run.transports.length ? { transports: run.transports } : {}),
        },
      ],
      extensions: { prf: { eval: { first: SALT } } },
    },
  })

// --- the page -----------------------------------------------------------------

const card = document.querySelector('#card')
const runs = []

const element = (tag, props) => Object.assign(document.createElement(tag), props)

function show(paragraphs, buttons = []) {
  card.replaceChildren(
    ...paragraphs.map((textContent, i) => element('p', { textContent, className: i ? '' : 'big' })),
  )
  if (!buttons.length) return
  const row = element('div', { className: 'row' })
  buttons.forEach(([textContent, onclick], i) => {
    row.append(
      element('button', { type: 'button', textContent, onclick, className: i ? '' : 'primary' }),
    )
  })
  card.append(row)
}

function start() {
  show(
    ['Save a test passkey', 'Save it where you would save a real one on this device.'],
    [['Start', () => save({ eval: { first: SALT } })]],
  )
}

async function save(prf, refusals = []) {
  const run = {
    notes: [...refusals],
    prompts: refusals.length + 1,
    key: random(32),
    transports: [],
  }
  show(['Waiting for your device…'])
  const began = performance.now()
  let made
  try {
    made = await create(prf)
  } catch (error) {
    const seconds = Math.round((performance.now() - began) / 1000)
    const note = `saving ${prf.eval ? 'with' : 'without'} the lock: ${error.name} after ${seconds} s`
    show(
      [
        'It was not saved',
        'If you closed it, start again. If the device refused by itself, try the other way.',
      ],
      [
        ['Start again', start],
        ...(prf.eval ? [['It refused: try the other way', () => save({}, [note])]] : []),
        [
          'It refused: finish here',
          () => finish({ ...run, notes: [...run.notes, note], outcome: 'NOT SAVED' }),
        ],
      ],
    )
    return
  }
  run.id = new Uint8Array(made.rawId)
  run.transports = made.response.getTransports?.() ?? []
  run.store = storeOf(made.response)
  run.enabled = made.getClientExtensionResults().prf?.enabled
  const secret = lockFrom(made)
  run.atSaving = Boolean(secret)
  if (secret) {
    run.locked = await lock(secret, run.key)
    offerCheck(run)
    return
  }
  // No lock at saving: does a second prompt come up by itself, or does it need a press?
  secondTap(run, false)
}

async function secondTap(run, pressed) {
  show(['One more tap', 'Waiting for your device…'])
  const began = performance.now()
  try {
    const answer = await ask(run)
    run.prompts += 1
    run.second = pressed ? 'needed a press' : 'came up by itself'
    const secret = lockFrom(answer)
    if (!secret) return finish({ ...run, outcome: 'CANNOT LOCK' })
    run.locked = await lock(secret, run.key)
    offerCheck(run)
  } catch (error) {
    run.notes.push(
      `second prompt ${pressed ? 'after a press' : 'by itself'}: ${error.name} after ${Math.round(performance.now() - began)} ms`,
    )
    show(
      ['One more tap', 'The passkey is saved, but it needs a second tap to open the key.'],
      [
        ['Continue', () => secondTap(run, true)],
        ['It refused: finish here', () => finish({ ...run, outcome: 'SECOND TAP FAILED' })],
      ],
    )
  }
}

function offerCheck(run) {
  const how = run.atSaving
    ? 'The key was locked as the passkey was saved.'
    : 'The key was locked on the second tap.'
  show(['Saved', `${how} Now check that the passkey opens it.`], [['Check', () => check(run)]])
}

async function check(run) {
  show(['Waiting for your device…'])
  try {
    const secret = lockFrom(await ask(run))
    const opened = secret && (await unlock(secret, run.locked))
    finish({
      ...run,
      outcome: opened && same(opened, run.key) ? 'OPENS THE KEY' : 'DOES NOT OPEN THE KEY',
    })
  } catch (error) {
    run.notes.push(`check: ${error.name}`)
    show(
      ['The check did not finish', 'If you closed it, check again.'],
      [
        ['Check again', () => check(run)],
        ['It refused: finish here', () => finish({ ...run, outcome: 'CHECK FAILED' })],
      ],
    )
  }
}

async function finish(run) {
  const canLock = run.enabled === undefined ? 'not said' : run.enabled ? 'yes' : 'no'
  const line = [
    browser(),
    run.store,
    run.outcome,
    run.id && `locked at saving: ${run.atSaving ? 'yes' : 'no'}`,
    run.id && `can lock: ${canLock}`,
    `prompts: ${run.prompts}`,
    run.second && `second prompt ${run.second}`,
    ...run.notes,
  ]
  runs.push(line.filter(Boolean).join(' · '))
  document.querySelector('#done').hidden = false
  document
    .querySelector('#runs')
    .replaceChildren(
      ...runs.map((textContent) => element('div', { className: 'result', textContent })),
    )

  let removal = []
  if (run.id) {
    const credentialId = btoa(String.fromCharCode(...run.id))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '')
    const asked =
      typeof PublicKeyCredential.signalUnknownCredential === 'function' &&
      (await PublicKeyCredential.signalUnknownCredential({ rpId, credentialId }).then(
        () => true,
        () => false,
      ))
    removal = [
      asked
        ? `The device was asked to remove “${NAME}”. If it is still in your passwords, delete it.`
        : `You can now delete “${NAME}” from your passwords.`,
    ]
  }
  show(
    [run.outcome === 'OPENS THE KEY' ? 'It works' : 'It did not work here', ...removal],
    [['Test another place to save', start]],
  )
}

document.querySelector('#copy').addEventListener('click', async ({ target }) => {
  const copied = await navigator.clipboard.writeText(runs.join('\n')).then(
    () => true,
    () => false,
  )
  target.textContent = copied ? 'Copied' : 'Could not copy: select the text above'
})

if (typeof PublicKeyCredential === 'function') start()
else show(['This browser has no passkeys'])
