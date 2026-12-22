import type { Meta, StoryObj } from '@storybook/react-vite'
import { KeyOnDevice } from './KeyOnDevice'
import { estivaId, estivaIdParameters } from './stories/harness'

/**
 * Prototype (PEEKS-2): what Estiva ID adds when a person's key moves to their
 * device. Read me: "Prototype/Keys on devices/Read me".
 *
 * A new browser uses today's "Sign in" screen unchanged: its one passkey tap
 * now also opens the key. These are the two moments that screen does not cover.
 */
const meta = {
  title: 'Entry/Key on device',
  component: KeyOnDevice,
  decorators: estivaId,
  parameters: { ...estivaIdParameters, layout: 'centered' },
  args: { app: 'Peek' },
} satisfies Meta<typeof KeyOnDevice>

export default meta
type Story = StoryObj<typeof meta>

/**
 * Still signed in to Estiva ID, but this browser holds no key yet: the first
 * open after the change, or after the browser's storage was cleared. Today this
 * person passes straight through; now it is one tap, once.
 */
export const Continue: Story = {
  name: 'Signed in, no key here yet',
  args: { stage: 'continue' },
}

/** The browser's passkey sheet is open. Cancelling it brings back the button, with nothing said. */
export const ContinueWaiting: Story = {
  name: 'Signed in, no key here yet: waiting',
  args: { stage: 'continue', busy: 'passkey' },
}

/** The passkey answered but the key did not open (a fault, not a cancel). */
export const ContinueFailed: Story = {
  name: 'Signed in, no key here yet: failed',
  args: { stage: 'continue', error: "Couldn't open Peek. Try again." },
}

/**
 * Signed in with Windows Hello, which can't lock a key (PEEKS-1). No skip
 * (Miky, 11 Dec): Peek opens after another passkey (a phone, a security
 * key, a password manager) or one saved here. Once per browser.
 */
export const CantLock: Story = {
  name: "Passkey can't open the apps",
  args: { stage: 'cant-lock', store: 'Windows Hello' },
}

/** Windows Hello is their only passkey: nothing to choose, so saving one is the button (Miky, 22 Dec). */
export const CantLockOnlyOne: Story = {
  name: "Passkey can't open the apps: their only passkey",
  args: { stage: 'cant-lock', store: 'Windows Hello', others: false },
}

/** Saved one; the browser now asks for it, which opens the app. */
export const CantLockSaved: Story = {
  name: "Passkey can't open the apps: saved, now use it",
  args: {
    stage: 'cant-lock',
    store: 'Windows Hello',
    others: false,
    busy: 'browser',
    note: 'Saved. Now use it to open Peek.',
  },
}

/** When the browser does not say where the passkey is stored. */
export const CantLockUnknownStore: Story = {
  name: "Passkey can't open the apps: store unknown",
  args: { stage: 'cant-lock' },
}

/**
 * "Choose another passkey": the browser's own sheet is open, offering what this
 * device knows: a phone by code, a security key, a passkey in a password manager.
 */
export const CantLockChoosing: Story = {
  name: "Passkey can't open the apps: choosing another",
  args: { stage: 'cant-lock', store: 'Windows Hello', busy: 'other' },
}

/** "Save a passkey in this browser": the browser asks where to save it. */
export const CantLockSaving: Story = {
  name: "Passkey can't open the apps: saving one",
  args: { stage: 'cant-lock', store: 'Windows Hello', busy: 'browser' },
}

/** They saved the new passkey in Windows Hello again. */
export const CantLockAgain: Story = {
  name: "Passkey can't open the apps: saved in Windows Hello again",
  args: {
    stage: 'cant-lock',
    store: 'Windows Hello',
    error: "That one can't either. Choose another.",
  },
}
