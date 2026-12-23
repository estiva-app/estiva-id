/**
 * Asked when a sign-out started somewhere other than an app or this page (LEAFO-12): a link anybody can write must not
 * cost a person what they typed. The answer goes to the server's `/logout` with the address as it came.
 */
export function SignOut({ onCancel }: { onCancel: () => void }) {
  return (
    <div className="page narrow">
      <header className="page-head">
        <h1>Estiva ID</h1>
      </header>
      <section className="card">
        <div className="card-head">
          <h2>Sign out?</h2>
        </div>
        <p className="card-note">
          This signs you out of every app in this browser. Anything not sent or saved is deleted.
        </p>
        <form className="row" method="post" action={`/logout${window.location.search}`}>
          <button type="submit" className="primary">
            Sign out
          </button>
          <button type="button" className="link" onClick={onCancel}>
            Cancel
          </button>
        </form>
      </section>
    </div>
  )
}
