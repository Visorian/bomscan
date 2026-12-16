const route = /^(?:#settings(?:-[a-z]+)?|#findings|#inventory)$/u

function element<T extends HTMLElement>(id: string, type: new () => T): T {
  const found = document.getElementById(id)
  if (!(found instanceof type)) {
    throw new TypeError(`The page has no #${id}.`)
  }
  return found
}

export { element, route }
