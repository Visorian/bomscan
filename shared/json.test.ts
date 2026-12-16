import { expect, it } from 'vitest'

import { fields, nullable, number, oneOf, optional, string } from './json.ts'

it('treats null and a missing value as absent only where the field is optional', () => {
  const data = fields({ empty: null, name: 'bomscan' })
  expect(optional(data.get('name'), string)).toBe('bomscan')
  expect(optional(data.get('empty'), string)).toBeNull()
  expect(optional(data.get('missing'), string)).toBeNull()
  expect(nullable(data.get('empty'), string)).toBeNull()
  expect(() => nullable(data.get('missing'), string)).toThrow('Expected a string, found undefined.')
  expect(() => optional(data.get('name'), number)).toThrow(
    'Expected a finite number, found a string.',
  )
})

it('names the kind of value it found, never the value itself', () => {
  expect(() => fields([])).toThrow('Expected an object, found an array.')
  expect(() => number(Number.NaN)).toThrow('Expected a finite number, found NaN.')
  expect(oneOf('dev', ['runtime', 'dev'])).toBe('dev')
  expect(() => oneOf('secret-token', ['runtime', 'dev'])).toThrow(
    'Expected runtime or dev, found another string.',
  )
  expect(() => oneOf(null, ['runtime', 'dev'])).toThrow('Expected runtime or dev, found null.')
})
