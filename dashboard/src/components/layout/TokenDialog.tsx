import { useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { useState, useSyncExternalStore, type SubmitEvent } from "react";

import { authSignal } from "../../api/authSignal";
import { tokenStore } from "../../api/token";
import { Button } from "../ui/Button";
import { Dialog } from "../ui/Dialog";
import { Field } from "../ui/Field";

/** Asks for the server's API token after any 401 (`chaos-kitten serve --token`). */
export function TokenDialog() {
  const open = useSyncExternalStore(
    (cb) => authSignal.subscribe(cb),
    () => authSignal.isUnauthorized(),
  );
  const qc = useQueryClient();
  const [token, setToken] = useState("");
  const hadToken = tokenStore.get() !== null;

  const close = () => {
    authSignal.reset();
    setToken("");
  };
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    if (!token.trim()) return;
    tokenStore.set(token);
    close();
    void qc.invalidateQueries();
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      size="sm"
      icon={
        <div className="grid size-9 place-items-center rounded-xl bg-brand/15 text-brand-strong">
          <KeyRound className="size-5" aria-hidden />
        </div>
      }
      title={hadToken ? "That token didn’t open the door" : "This kitten is guarded"}
      description={
        <>
          The server was started with <code className="font-mono text-fg">--token</code>. Paste the token printed in the terminal
          that runs <code className="font-mono text-fg">chaos-kitten serve</code> (or the value of{" "}
          <code className="font-mono text-fg">$CHAOS_KITTEN_SERVER_TOKEN</code>).
        </>
      }
      footer={
        <>
          <Button variant="ghost" onClick={close}>
            Not now
          </Button>
          <Button variant="primary" type="submit" form="token-form" disabled={!token.trim()}>
            Unlock dashboard
          </Button>
        </>
      }
    >
      <form id="token-form" onSubmit={submit}>
        <Field label="API token" hint="Stored in this browser’s localStorage. Clear it any time from Settings.">
          {(props) => (
            <input
              {...props}
              data-autofocus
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
