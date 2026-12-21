/**
 * Trusted Types: con `require-trusted-types-for 'script'` nella CSP il browser
 * rifiuta ogni stringa passata a un sink DOM (innerHTML, register di un service
 * worker, new Worker…) che non sia uscita da una policy dichiarata qui. La CSP
 * elenca per nome le sole due policy ammesse (`trusted-types keyward default`),
 * quindi nessuno — una dipendenza compromessa compresa — può crearne altre.
 *
 *  - `keyward`: l'unica strada per l'HTML. La usa solo l'anteprima Markdown,
 *    che riceve l'output di renderMarkdown() (escape totale, poi tag fissi).
 *  - `default`: il browser la chiama da solo per i sink raggiunti con una
 *    stringa nuda. Lascia passare solo URL di script del nostro origin (il
 *    service worker, i worker blob: creati dalla pagina stessa) e rifiuta
 *    tutto il resto, HTML e codice compresi.
 *
 * Dove il browser non supporta Trusted Types non cambia nulla: niente
 * `window.trustedTypes`, la direttiva CSP viene ignorata, si usano stringhe.
 */

type Policy = { createHTML(input: string): unknown };
type Factory = {
  createPolicy(
    name: string,
    rules: {
      createHTML?: (input: string) => string;
      createScript?: (input: string) => string;
      createScriptURL?: (input: string) => string;
    }
  ): Policy;
};

const factory = (window as unknown as { trustedTypes?: Factory }).trustedTypes;

function sameOriginScriptUrl(input: string): string {
  const url = new URL(input, window.location.href);
  // blob: eredita l'origin di chi lo crea: `new URL("blob:https://x/…").origin`
  // restituisce proprio quell'origin.
  if (url.origin !== window.location.origin) {
    throw new TypeError(`Trusted Types: script URL fuori origin rifiutato: ${url.origin}`);
  }
  return input;
}

function reject(input: string): string {
  throw new TypeError(`Trusted Types: sink non ammesso (${input.slice(0, 40)}…)`);
}

const htmlPolicy: Policy | null = factory
  ? factory.createPolicy("keyward", { createHTML: (s) => s })
  : null;

if (factory) {
  factory.createPolicy("default", {
    createHTML: reject,
    createScript: reject,
    createScriptURL: sameOriginScriptUrl,
  });
}

/**
 * HTML già sanificato → valore accettato da `dangerouslySetInnerHTML`.
 * Chiamarlo SOLO con l'output di un sanitizer: la policy non controlla nulla,
 * è il punto unico in cui il codice dichiara "questo HTML è sicuro".
 */
export function trustedHtml(sanitized: string): string {
  // React passa l'oggetto TrustedHTML a innerHTML così com'è; il cast serve
  // solo ai tipi di React, che conoscono le stringhe.
  return (htmlPolicy ? htmlPolicy.createHTML(sanitized) : sanitized) as string;
}
