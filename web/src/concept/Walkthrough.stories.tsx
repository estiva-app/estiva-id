import type { Meta, StoryObj } from '@storybook/react-vite'
import { type ReactNode, useState } from 'react'
import { estivaId, estivaIdParameters } from '../stories/harness'
import { PASSKEYS, Page, type Passkey, Passkeys, Reminder, SAVED, type Said } from './Account'
import { NewKeyCard, PersonPage, PutBack, RecoveryLink, Remove } from './Admin'
import { Approve, TestBrowser, TestingAsYou } from './Claude'
import { Join, KeepsNoKey, OpensApp, SecondPasskey } from './Joining'
import { FromOtherDevice, NewKey, OpenKey, StartAgain, UseLink } from './Recovery'
import { Sheet } from './kit'

/** Click through each moment from start to end. The dashed box stands in for the browser. */
const meta = {
  title: 'Prototype/Only you can open your key/Click through',
  decorators: estivaId,
  parameters: { ...estivaIdParameters, layout: 'fullscreen' },
} satisfies Meta

export default meta
type Story = StoryObj

const only = (key: string) => PASSKEYS[key] as Passkey

/** The screen, with the browser's window under it while a passkey is asked for. */
const With = ({ screen, sheet }: { screen: ReactNode; sheet?: ReactNode }) => (
  <>
    {screen}
    {sheet}
  </>
)

type JoinAt = 'join' | 'hello' | 'hello-again' | 'second' | 'done' | 'skipped'

function JoinFlow() {
  const [at, setAt] = useState<JoinAt>('join')
  const [asking, setAsking] = useState(false)
  const go = (next: JoinAt) => () => {
    setAt(next)
    setAsking(false)
  }
  const open = () => setAsking(true)
  const cancel = { label: 'Cancel', onPick: () => setAsking(false) }
  if (at === 'join')
    return (
      <With
        screen={<Join waiting={asking} onCreate={open} />}
        sheet={
          asking && (
            <Sheet
              picks={[
                { label: 'Save in a password manager', onPick: go('second') },
                { label: 'Save in Windows Hello', onPick: go('hello') },
                cancel,
              ]}
            />
          )
        }
      />
    )
  if (at === 'hello' || at === 'hello-again')
    return (
      <With
        screen={<KeepsNoKey again={at === 'hello-again'} waiting={asking} onSave={open} />}
        sheet={
          asking && (
            <Sheet
              picks={[
                { label: 'Save on a phone', onPick: go('second') },
                { label: 'Save in Windows Hello', onPick: go('hello-again') },
                cancel,
              ]}
            />
          )
        }
      />
    )
  if (at === 'second')
    return (
      <With
        screen={<SecondPasskey waiting={asking} onSave={open} onSkip={go('skipped')} />}
        sheet={
          asking && <Sheet picks={[{ label: 'Save on a phone', onPick: go('done') }, cancel]} />
        }
      />
    )
  return (
    <OpensApp
      note={
        at === 'skipped'
          ? 'The reminder stays in the account menu and in Estiva ID.'
          : 'Two passkeys, so no reminder.'
      }
    />
  )
}

export const Joining: Story = { name: 'Joining from an invite', render: () => <JoinFlow /> }

function ReminderFlow({ phone }: { phone?: boolean }) {
  const [passkeys, setPasskeys] = useState<Passkey[]>([only('mac')])
  const [asking, setAsking] = useState(false)
  const [said, setSaid] = useState<Said>(null)
  const end = (next: Said, added?: Passkey) => () => {
    setAsking(false)
    setSaid(next)
    if (added) setPasskeys((now) => [...now.filter((p) => p.id !== added.id), added])
  }
  const ready = passkeys.filter((p) => p.opens === 'ready').length
  return (
    <Page>
      {ready < 2 && <Reminder copyKept waiting={asking} onAdd={() => setAsking(true)} />}
      {asking && (
        <Sheet
          picks={
            phone
              ? [
                  {
                    label: 'The phone says it has no passkey',
                    onPick: end({ tone: 'warn', text: SAVED.none }),
                  },
                  { label: 'Cancel', onPick: end(null) },
                ]
              : [
                  {
                    label: 'Save on a phone',
                    onPick: end({ tone: 'ok', text: SAVED.ready }, only('phone')),
                  },
                  {
                    label: 'Save in Windows Hello',
                    onPick: end({ tone: 'warn', text: SAVED.hello }, only('hello')),
                  },
                  { label: 'Cancel', onPick: end(null) },
                ]
          }
        />
      )}
      <Passkeys
        passkeys={passkeys}
        said={said}
        waiting={asking ? 'add' : null}
        onAdd={() => setAsking(true)}
        onRevoke={(id) => {
          setPasskeys((now) => now.filter((p) => p.id !== id))
          setSaid({ tone: 'ok', text: 'Passkey revoked. Sign out other devices too.' })
        }}
      />
    </Page>
  )
}

export const AddingASecond: Story = {
  name: 'Adding a second passkey',
  render: () => <ReminderFlow />,
}

export const AddingOnAPhone: Story = {
  name: 'Adding one on a phone with none',
  render: () => <ReminderFlow phone />,
}

type RecoverAt =
  | 'link'
  | 'open'
  | 'tried'
  | 'device'
  | 'again'
  | 'new-key'
  | 'second'
  | 'back'
  | 'in'

function RecoverFlow() {
  const [at, setAt] = useState<RecoverAt>('link')
  const [asking, setAsking] = useState(false)
  const [vouched, setVouched] = useState(false)
  const go = (next: RecoverAt) => () => {
    setAt(next)
    setAsking(false)
  }
  const open = () => setAsking(true)
  const cancel = { label: 'Cancel', onPick: () => setAsking(false) }
  const sheet = (picks: { label: string; onPick: () => void }[]) =>
    asking && <Sheet picks={[...picks, cancel]} />
  if (at === 'link')
    return (
      <With
        screen={<UseLink waiting={asking} onCreate={open} />}
        sheet={sheet([{ label: 'Save the passkey', onPick: go('open') }])}
      />
    )
  if (at === 'open' || at === 'tried')
    return (
      <With
        screen={
          <OpenKey
            tried={at === 'tried'}
            waiting={asking}
            onTry={open}
            onOtherDevice={go('device')}
            onStartAgain={go('again')}
          />
        }
        sheet={sheet([
          { label: 'Use one from before', onPick: go('back') },
          { label: "Use one that can't open it", onPick: go('tried') },
        ])}
      />
    )
  if (at === 'device')
    return (
      <With
        screen={<FromOtherDevice waiting={asking} onTry={open} onBack={go('open')} />}
        sheet={sheet([{ label: 'Use the new passkey', onPick: go('back') }])}
      />
    )
  if (at === 'again')
    return (
      <With
        screen={<StartAgain waiting={asking} onConfirm={open} onBack={go('open')} />}
        sheet={sheet([{ label: "Use the link's passkey", onPick: go('new-key') }])}
      />
    )
  if (at === 'new-key')
    return (
      <With
        screen={<NewKey vouched={vouched} waiting={asking} onVouch={open} onNext={go('second')} />}
        sheet={sheet([
          {
            label: 'Use your passkey',
            onPick: () => {
              setVouched(true)
              setAsking(false)
            },
          },
        ])}
      />
    )
  if (at === 'second')
    return (
      <With
        screen={<SecondPasskey waiting={asking} onSave={open} onSkip={go('in')} />}
        sheet={sheet([{ label: 'Save on a phone', onPick: go('in') }])}
      />
    )
  return (
    <OpensApp
      note={at === 'back' ? 'Same key, same teams, same name.' : 'A new key, on no team yet.'}
    />
  )
}

export const RecoveryLinkFlow: Story = {
  name: 'Using a recovery link',
  render: () => <RecoverFlow />,
}

function AdminFlow() {
  const [removed, setRemoved] = useState(false)
  const [back, setBack] = useState(false)
  const [asking, setAsking] = useState<'remove' | 'back' | 'key' | null>(null)
  const [issued, setIssued] = useState(false)
  const [switched, setSwitched] = useState(false)
  const stop = () => setAsking(null)
  return (
    <PersonPage removed={removed}>
      {!removed && <RecoveryLink issued={issued} onIssue={() => setIssued(true)} />}
      {!removed && (
        <NewKeyCard
          confirming={asking === 'key'}
          done={switched}
          onAsk={() => setAsking('key')}
          onCancel={stop}
          onConfirm={() => {
            setSwitched(true)
            stop()
          }}
        />
      )}
      {(removed || back) && (
        <PutBack
          confirming={asking === 'back'}
          done={back}
          onAsk={() => setAsking('back')}
          onCancel={stop}
          onConfirm={() => {
            setRemoved(false)
            setBack(true)
            stop()
          }}
        />
      )}
      <Remove
        confirming={asking === 'remove'}
        done={removed}
        onAsk={() => setAsking('remove')}
        onCancel={stop}
        onConfirm={() => {
          setRemoved(true)
          setBack(false)
          stop()
        }}
      />
    </PersonPage>
  )
}

export const AsAnAdmin: Story = { name: 'As an admin', render: () => <AdminFlow /> }

function ClaudeFlow() {
  const [at, setAt] = useState<'ready' | 'denied' | 'approved' | 'account' | 'revoked'>('ready')
  const [asking, setAsking] = useState(false)
  if (at === 'account')
    return (
      <Page>
        <TestingAsYou onRevoke={() => setAt('revoked')} />
        <Passkeys passkeys={[only('mac'), only('phone')]} />
      </Page>
    )
  if (at === 'revoked') return <TestBrowser at="revoked" />
  return (
    <>
      <Approve
        at={at}
        waiting={asking}
        onApprove={() => setAsking(true)}
        onDeny={() => setAt('denied')}
      />
      {asking && (
        <Sheet
          picks={[
            {
              label: 'Use your passkey',
              onPick: () => {
                setAsking(false)
                setAt('approved')
              },
            },
            { label: 'Cancel', onPick: () => setAsking(false) },
          ]}
        />
      )}
      {at === 'approved' && (
        <Sheet picks={[{ label: 'Open your account', onPick: () => setAt('account') }]} />
      )}
    </>
  )
}

export const ClaudeTests: Story = {
  name: 'Letting Claude test as you',
  render: () => <ClaudeFlow />,
}
