/**
 * Stub al posto di `@xmldom/xmldom`.
 *
 * kdbxweb ricade su xmldom solo quando il runtime NON ha `DOMParser` e
 * `XMLSerializer` nativi (`createDOMParser` / `createXMLSerializer` in
 * kdbxweb/lib/utils/xml-utils.ts): è il percorso Node, che un browser non
 * prende mai. Il bundler però non lo sa e imbarcava xmldom lo stesso, quindi il
 * bundle spediva a ogni client un pacchetto con cinque advisory aperte — codice
 * morto, ma comunque scaricato ed eseguibile.
 *
 * L'alias in vite.config.ts manda quel `require` qui. Se un giorno il fallback
 * venisse davvero preso, si vuole saperlo subito e con un messaggio chiaro,
 * non un `undefined is not a constructor` dentro il parsing di un .kdbx.
 */
function unavailable(): never {
  throw new Error(
    "@xmldom/xmldom non è incluso nel bundle: questo runtime deve avere DOMParser e XMLSerializer nativi."
  );
}

export class DOMParser {
  constructor() {
    unavailable();
  }
}

export class XMLSerializer {
  constructor() {
    unavailable();
  }
}

export default { DOMParser, XMLSerializer };
