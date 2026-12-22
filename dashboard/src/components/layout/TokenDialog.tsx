import { useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { useEffect, useState, useSyncExternalStore, type SubmitEvent } from "react";

import { authSignal } from "../../api/authSignal";
import { adoptTokenFromLocation, tokenFromInput, tokenStore } from "../../api/token";
import { Button } from "../ui/Button";
import { Dialog } from "../ui/Dialog";
import { Field } from "../ui/Field";

/**
 * Asks for the server's API token after any 401. `chaos-kitten serve` prints a
 * link with the token in its fragment (`#token=…`); the user can paste either
 * that whole link or just the token.
 */
export function TokenDialog() {
  const open = useSyncExternalStore(
    (cb) => authSignal.subscribe(cb),
    () => authSignal.isUnauthorized(),
  );
  const qc = useQueryClient();
  const [token, setToken] = useState("");
  const hadToken = tokenStore.get() !== null;

  // The printed `…/#token=` link opened in a tab that already shows the
  // dashboard only changes the fragment (no reload): adopt it then too.
  useEffect(() => {
    const onHashChange = () => {
      if (!adoptTokenFromLocation()) return;
      authSignal.reset();
      setToken("");
      void qc.invalidateQueries();
    };
    window.addEventListener("hashchange", onHashChange);
    return () => {
      window.removeEventListener("hashchange", onHashChange);
    };
  }, [qc]);

  const close = () => {
    authSignal.reset();
    setToken("");
  };
  const parsed = tokenFromInput(token);
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    if (!parsed) return;
    tokenStore.set(parsed);
    close();
    void qc.invalidateQueries();
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      size="sm"
      icon={
        <div className="grid size-9 place-items-center rounded-full bg-surface-2 text-fg">
          <KeyRound className="size-5" aria-hidden />
        </div>
      }
      title={hadToken ? "That token didn’t open the door" : "This kitten is guarded"}
      description={
        <>
          The API needs a token. Open the link that <code className="font-mono text-fg">chaos-kitten serve</code> printed (it ends in{" "}
          <code className="font-mono text-fg">#token=…</code>), or paste that link or the token here: the value of{" "}
          <code className="font-mono text-fg">--token</code> or <code className="font-mono text-fg">$CHAOS_KITTEN_SERVER_TOKEN</code> if you
          set one.
        </>
      }
      footer={
        <>
          <Button variant="ghost" onClick={close}>
            Not now
          </Button>
          <Button variant="primary" type="submit" form="token-form" disabled={!parsed}>
            Unlock dashboard
          </Button>
        </>
      }
    >
      <form id="token-form" onSubmit={submit}>
        <Field
          label="API token or dashboard link"
          hint="Kept for this tab only (sessionStorage) and sent as a bearer header. Clear it any time from Settings."
        >
          {(props) => (
            <input
              {...props}
              autoFocus
              type="password"
              autoComplete="off"
              spellCheck={false}
              className="field-input font-mono"
              value={token}
              onChange={(e) => {
                setToken(e.target.value);
              }}
            />
          )}
        </Field>
      </form>
    </Dialog>
  );
}
