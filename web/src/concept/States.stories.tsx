import type { Meta, StoryObj } from '@storybook/react-vite'
import type { ReactNode } from 'react'
import { estivaId, estivaIdParameters } from '../stories/harness'
import { Activity, PASSKEYS, Page, type Passkey, Passkeys, Reminder, SAVED } from './Account'
import { NewKeyCard, PersonPage, PutBack, RecoveryLink, Remove } from './Admin'
import { Approve, TestBrowser, TestingAsYou } from './Claude'
import { InviteOver, Join, KeepsNoKey, SecondPasskey } from './Joining'
import {
  FromOtherDevice,
  KeyChanged,
  LinkOver,
  NewKey,
  OpenKey,
  RemovedSignIn,
  StartAgain,
  UseLink,
} from './Recovery'

/** Every state of every screen, side by side. A cancelled passkey brings back the first one. */
const meta = {
  title: 'Prototype/Only you can open your key/Every state',
  decorators: estivaId,
  parameters: { ...estivaIdParameters, layout: 'fullscreen' },
} satisfies Meta

export default meta
type Story = StoryObj

const OFFLINE = "Couldn't reach Estiva ID. Try again."
const NOT_SAVED = "Couldn't save the passkey. Try again."
const keys = (...ids: string[]) => ids.map((id) => PASSKEYS[id] as Passkey)

/** A labelled column of states, so each one can be named in a comment. */
const states = (all: Record<string, ReactNode>): Story['render'] =>
  function States() {
    return (
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 24, padding: 16 }}>
        {Object.entries(all).map(([name, screen]) => (
          <section key={name} style={{ flex: '1 1 340px', maxWidth: 560, minWidth: 0 }}>
            <p className="cred-meta" style={{ margin: 0 }}>
              {name}
            </p>
            {screen}
          </section>
        ))}
      </div>
    )
  }

export const JoinStates: Story = {
  name: 'Joining: first passkey',
  render: states({
    Opened: <Join />,
    'Checking the link': <div className="centered">Checking that invite…</div>,
    Waiting: <Join waiting />,
    'Not saved': <Join error={NOT_SAVED} />,
    'Link ran out': <InviteOver>That invite has expired. Ask for a new one.</InviteOver>,
    'Link used': <InviteOver>That invite has already been used. Sign in instead.</InviteOver>,
  }),
}

export const WindowsHello: Story = {
  name: 'Joining: only Windows Hello',
  render: states({
    'Right after, and on coming back later': <KeepsNoKey />,
    Waiting: <KeepsNoKey waiting />,
    'Saved in Windows Hello again': <KeepsNoKey again />,
    'Not saved': <KeepsNoKey error={NOT_SAVED} />,
  }),
}

export const SecondStates: Story = {
  name: 'Joining: second passkey',
  render: states({
    Asked: <SecondPasskey />,
    Waiting: <SecondPasskey waiting />,
    'Not saved': <SecondPasskey error={NOT_SAVED} />,
  }),
}

export const ReminderStates: Story = {
  name: 'The reminder in Estiva ID',
  render: states({
    'Someone new': <Reminder />,
    'Someone already here': <Reminder copyKept />,
    Waiting: <Reminder waiting />,
    'Not saved': <Reminder error={NOT_SAVED} />,
  }),
}

export const PasskeyStates: Story = {
  name: 'Your passkeys',
  render: states({
    'Two that open your apps': <Passkeys passkeys={keys('mac', 'phone')} />,
    'One of each kind': <Passkeys passkeys={keys('mac', 'old', 'hello')} />,
    'Using one once': <Passkeys passkeys={keys('mac', 'old')} waiting="old" />,
    'Used once': (
      <Passkeys
        passkeys={[...keys('mac'), { ...(PASSKEYS.old as Passkey), opens: 'ready' }]}
        said={{ tone: 'ok', text: SAVED.used }}
      />
    ),
    Adding: <Passkeys passkeys={keys('mac')} waiting="add" />,
    Added: <Passkeys passkeys={keys('mac', 'phone')} said={{ tone: 'ok', text: SAVED.ready }} />,
    'Added in Windows Hello': (
      <Passkeys passkeys={keys('mac', 'hello')} said={{ tone: 'warn', text: SAVED.hello }} />
    ),
    'On a phone with no passkey': (
      <Passkeys passkeys={keys('mac')} said={{ tone: 'warn', text: SAVED.none }} />
    ),
    'Not saved': <Passkeys passkeys={keys('mac')} said={{ tone: 'error', text: NOT_SAVED }} />,
  }),
}

export const AccountPage: Story = {
  name: 'The whole account page',
  render: () => (
    <Page>
      <Reminder copyKept />
      <Passkeys passkeys={keys('mac', 'hello')} />
      <TestingAsYou />
      <Activity
        lines={[
          { what: 'You added a passkey', when: '27 Dec 2026, 14:05' },
          { what: 'You signed in', when: '27 Dec 2026, 09:12' },
        ]}
      />
    </Page>
  ),
}

export const LinkStates: Story = {
  name: 'Recovery link: signing in',
  render: states({
    Opened: <UseLink />,
    'A new invite, someone who was here before': <UseLink invitedAgain />,
    'Checking the link': <div className="centered">Checking that link…</div>,
    Waiting: <UseLink waiting />,
    'Not saved': <UseLink error={NOT_SAVED} />,
    'Link ran out': (
      <LinkOver>That recovery link has expired. Ask an admin for a new one.</LinkOver>
    ),
    'Link used': <LinkOver>That recovery link has already been used. Sign in instead.</LinkOver>,
    'Person removed': <LinkOver>You no longer have access. Ask an admin.</LinkOver>,
  }),
}

export const OpenKeyStates: Story = {
  name: 'Recovery link: opening your key',
  render: states({
    'Right after, and on coming back later': <OpenKey />,
    Waiting: <OpenKey waiting />,
    "A passkey that can't open it": <OpenKey tried />,
    'No connection': <OpenKey error={OFFLINE} />,
    'With another device': <FromOtherDevice />,
  }),
}

export const StartAgainStates: Story = {
  name: 'Starting again',
  render: states({
    Asked: <StartAgain />,
    'Asked, as an admin': <StartAgain admin />,
    Waiting: <StartAgain waiting />,
    Failed: <StartAgain error="Nothing changed. Try again." />,
    Done: <NewKey />,
    'Done, no agent': <NewKey agent={false} />,
    'Agent kept': <NewKey vouched />,
    'Agent not kept': <NewKey error="Couldn't keep Claude. Try again." />,
  }),
}

export const OtherDevices: Story = {
  name: 'A device with the key from before',
  render: states({
    'After starting again': <KeyChanged to="new" />,
    'After an admin switched back': <KeyChanged to="old" />,
    Waiting: <KeyChanged to="new" waiting />,
    "Passkey that doesn't fit": (
      <KeyChanged to="old" error="That passkey is for your other key. Try another." />
    ),
    'Recent account activity': (
      <Activity
        lines={[
          { what: 'Your earlier key came back', by: 'Katerina', when: '22 Dec 2026, 10:30' },
          { what: 'You started again with a new key', when: '20 Dec 2026, 09:41' },
          { what: 'A recovery link was made', by: 'Katerina', when: '20 Dec 2026, 09:15' },
        ]}
      />
    ),
  }),
}

export const AdminRecovery: Story = {
  name: 'Admin: recovery link',
  render: states({
    Before: <RecoveryLink />,
    Issuing: <RecoveryLink busy />,
    Made: <RecoveryLink issued />,
    Failed: <RecoveryLink error="Couldn't make the link. Try again." />,
    'On your own page': <RecoveryLink own />,
  }),
}

export const AdminNewKey: Story = {
  name: 'Admin: undoing a new key',
  render: states({
    Before: <NewKeyCard />,
    Asked: <NewKeyCard confirming />,
    Switching: <NewKeyCard confirming busy />,
    Done: <NewKeyCard done />,
    Failed: <NewKeyCard confirming error="Couldn't switch back. Try again." />,
  }),
}

export const AdminRemove: Story = {
  name: 'Admin: removing and putting back',
  render: states({
    'Remove: before': <Remove />,
    'Remove: asked': <Remove confirming />,
    'Remove: working': <Remove confirming busy />,
    'Remove: done': (
      <PersonPage removed>
        <Remove done />
      </PersonPage>
    ),
    'Remove: failed': <Remove confirming error="Couldn't offboard Ravi Chandra. Try again." />,
    'Put back: before': <PutBack />,
    'Put back: asked': <PutBack confirming />,
    'Put back: working': <PutBack confirming busy />,
    'Put back: done': <PutBack done />,
    'Put back: failed': <PutBack confirming error="Couldn't reinstate Ravi Chandra. Try again." />,
    'What the removed person sees': <RemovedSignIn />,
  }),
}

export const ClaudeAsks: Story = {
  name: 'Claude: approving',
  render: states({
    Asked: <Approve at="ready" />,
    "Your key isn't open here": <Approve at="closed" />,
    "This passkey can't open it": <Approve at="cant-open" />,
    'Looking up': <Approve at="loading" />,
    Waiting: <Approve at="ready" waiting />,
    Failed: <Approve at="ready" error="Couldn't approve. Try again." />,
    Approved: <Approve at="approved" />,
    'Not allowed': <Approve at="denied" />,
    'Request ran out': <Approve at="lapsed" />,
    'Someone else opens the link': <Approve at="not-yours" />,
  }),
}

export const ClaudeTesting: Story = {
  name: 'Claude: while it tests',
  render: states({
    'In your account': <TestingAsYou />,
    Revoking: <TestingAsYou revoking />,
    'Not revoked': <TestingAsYou error="Couldn't revoke. Try again." />,
    'Test browser: asking your device': <TestBrowser at="asking" />,
    'Test browser: no device answers': <TestBrowser at="no-device" />,
    'Test browser: the day is over': <TestBrowser at="ended" />,
    'Test browser: revoked': <TestBrowser at="revoked" />,
  }),
}
