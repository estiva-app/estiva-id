import type { Meta, StoryObj } from '@storybook/react-vite'
import { PasskeysCard, REVOKED_NOTICE, SAVED, signedOutNotice } from './PasskeysCard'
import {
  PUBKEY,
  credentials,
  helloCredential,
  phoneCredential,
  platformCredential,
  securityKeyCredential,
} from './stories/fixtures'
import { estivaId, estivaIdParameters } from './stories/harness'

/**
 * The devices that can sign in as you.
 *
 * Takes its credentials as a prop, so every case here is real data rather than
 * a stubbed request — including the ones that need hardware to reach honestly.
 */
const meta = {
  title: 'Account/PasskeysCard',
  component: PasskeysCard,
  decorators: estivaId,
  parameters: {
    ...estivaIdParameters,
    layout: 'padded',
  },
  args: { onChange: () => {}, person: PUBKEY.cath },
} satisfies Meta<typeof PasskeysCard>

export default meta
type Story = StoryObj<typeof meta>

/** Three devices of different kinds — the shape of a settled account. */
export const Several: Story = {
  args: { credentials },
}

/** Right after enrolling: one passkey, never yet used to sign in. */
export const JustEnrolled: Story = {
  args: { credentials: [{ ...platformCredential, opens: 'ready', lastUsedAt: null }] },
}

/**
 * A single passkey, which is the case where removing it must not be offered
 * casually — it is the only way in.
 */
export const OnlyOne: Story = {
  args: { credentials: [platformCredential] },
}

/** Its lock came as it was saved: it opens the apps, and is used once before the old one can go. */
export const SavedAndReady: Story = {
  args: {
    credentials: [platformCredential, { ...phoneCredential, opens: 'ready', lastUsedAt: null }],
    initialNotice: { tone: 'ok', text: SAVED.ready },
  },
}

/** Saved in Windows Hello, which signs in and never opens the apps. */
export const SavedInWindowsHello: Story = {
  args: {
    credentials: [platformCredential, { ...helloCredential, lastUsedAt: null }],
    initialNotice: { tone: 'warn', text: SAVED.hello },
  },
}

/** A hardware key: no nickname, single-device, not backed up, never used. */
export const SecurityKey: Story = {
  args: { credentials: [securityKeyCredential] },
}

/** Synced from a phone — backed up, hybrid transport. */
export const Phone: Story = {
  args: { credentials: [phoneCredential] },
}

/**
 * No passkeys at all.
 *
 * Unreachable through the app — enrolment mints one — but reachable by revoking
 * the last, so the empty state is worth having a design for.
 */
export const None: Story = {
  args: { credentials: [] },
}

/** Right after "Sign out other devices": a device holding the key locks once its signer checks. */
export const AfterSignOutOthers: Story = {
  args: { credentials, initialNotice: { tone: 'ok', text: signedOutNotice(2) } },
}

/** Right after revoking a passkey. */
export const AfterRevoke: Story = {
  args: { credentials, initialNotice: { tone: 'ok', text: REVOKED_NOTICE } },
}
