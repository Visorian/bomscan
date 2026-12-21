import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { pythonMarker } from '../pilot/python-marker.ts'

test('CPython markers compare numeric releases and distinguish minor from full versions', () => {
  assert.equal(pythonMarker("'3.9' < python_version", '3.14'), true)
  assert.equal(pythonMarker("python_full_version === '3.14.0'", '3.14'), true)
  assert.equal(
    pythonMarker("python_version == '3.14' and implementation_version > '3.14.9'", '3.14.10'),
    true,
  )
  assert.equal(pythonMarker("python_full_version == '3.12.*'", '3.12.3'), true)
  assert.equal(pythonMarker("python_full_version != '3.1.*'", '3.12.3'), true)
  assert.equal(pythonMarker("python_full_version ~= '3.12.1'", '3.13'), false)
})

test('parentheses change the precedence of "and" and "or" for base dependencies', () => {
  const platforms = `platform_machine == "x86_64" or sys_platform in 'win32,darwin'`
  assert.equal(pythonMarker(`${platforms} and extra == 'dev'`, '3.14'), true)
  assert.equal(pythonMarker(`(${platforms}) and extra == 'dev'`, '3.14'), false)
})

test('matches Linux and CPython fields with case-sensitive membership', () => {
  assert.equal(
    pythonMarker(
      "os_name == 'posix' and 'Linux' == platform_system and sys_platform in 'linux,darwin'",
      '3.14',
    ),
    true,
  )
  assert.equal(
    pythonMarker(
      "platform_python_implementation not in 'PyPy,cpython' and implementation_name == 'cpython'",
      '3.14',
    ),
    true,
  )
})

test('unsupported fields, invalid expressions and excessive nesting remain unresolved', () => {
  const linux = "sys_platform == 'linux'"
  for (const marker of [
    "platform_release >= '6'",
    "extra in 'test,dev'",
    "python_version >= '3.*'",
    `${linux} or unknown == 'anything'`,
    `${linux} and`,
    `(${linux}`,
    `${linux})`,
    `${'('.repeat(10000)}${linux}${')'.repeat(10000)}`,
  ]) {
    assert.equal(pythonMarker(marker, '3.14'), undefined, marker)
  }
})
