#!/usr/bin/env node
/**
 * 发布产物冒烟：按包导出真实加载 client 入口（require + import），
 * 断言 apply/default 可调用、导出 RemoteAction、注册 /remote 弹出菜单与结果弹层。需先 build。
 */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const requireFromPackage = createRequire(join(packageDir, 'package.json'))
const specifier = '@gooftoken/remote-control/client'
const failures = []

function check(ok, message) {
  if (ok) {
    console.log(`ok - ${message}`)
  } else {
    failures.push(message)
    console.error(`not ok - ${message}`)
  }
}

function assertLoadable(mod, source) {
  check(typeof mod.apply === 'function', `${source}: apply 可调用`)
  check(typeof mod.default?.apply === 'function', `${source}: default.apply 可调用`)
  check(mod.name === 'remote-control-client', `${source}: name 正确`)
  check(typeof mod.RemoteAction === 'function', `${source}: 导出 RemoteAction`)
}

function fakeContext() {
  const slots = []
  const decorations = []
  const scope = {
    commandUi: {
      decorate(decoration) {
        decorations.push(decoration)
        return () => undefined
      },
    },
    slots: {
      inject(_name, callback) {
        callback()
      },
      register(options, component) {
        slots.push({ options, component })
      },
    },
    effect(run) {
      run()
    },
  }
  return {
    slots,
    decorations,
    ctx: {
      inject(_deps, callback) {
        callback(scope)
      },
    },
  }
}

function assertApplies(apply, source) {
  const { ctx, slots, decorations } = fakeContext()
  apply(ctx)
  // 客户端注册结果弹层、宿主级 E2EE 配对弹层与侧栏远控标记；会话头部按钮已移除。
  check(decorations.length === 1, `${source}: 只注册一个命令菜单`)
  check(decorations[0]?.name === 'remote', `${source}: 菜单挂在 /remote 命令上`)
  check(decorations[0]?.ui?.kind === 'popupSelect', `${source}: 菜单类型为 popupSelect`)
  check(slots.length === 4, `${source}: 注册结果弹层、配对弹层与两处远控标记`)
  const slotIds = slots.map((entry) => entry.options?.id)
  check(slotIds.includes('gooftoken-remote-result'), `${source}: 注册 shell.overlay 结果弹层`)
  check(slotIds.includes('gooftoken-remote-pairing'), `${source}: 注册宿主级配对弹层`)
  check(slotIds.includes('gooftoken-remote-shared'), `${source}: 注册会话行尾远控标记`)
  check(slotIds.includes('gooftoken-remote-shared-hover'), `${source}: 注册会话悬停卡片远控标记`)
  check(
    slots.every((entry) => typeof entry.component === 'function'),
    `${source}: 插槽组件为函数`,
  )
}

/** React 必须由宿主提供：产物只能外部引用，不得内嵌实现（否则 hooks dispatcher 分裂）。 */
function assertReactExternal() {
  let artifact
  try {
    artifact = readFileSync(join(packageDir, 'lib', 'client.cjs'), 'utf8')
  } catch (error) {
    failures.push(`读取 lib/client.cjs 失败: ${error.message}`)
    return
  }
  check(/require\(['"]react['"]\)/.test(artifact), 'client 产物保留对 react 的外部引用')
  const inlined = [
    'react.development',
    'react.production',
    'REACT_ELEMENT_TYPE',
    '__SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED',
    'Minified React error',
  ].filter((marker) => artifact.includes(marker))
  check(
    inlined.length === 0,
    `client 产物未内嵌 React 实现${inlined.length > 0 ? `（命中: ${inlined.join(', ')}）` : ''}`,
  )
}

assertReactExternal()

let cjs
try {
  const resolved = requireFromPackage.resolve(specifier)
  check(resolved.endsWith('.cjs'), `require 解析到 .cjs (${resolved})`)
  cjs = requireFromPackage(specifier)
} catch (error) {
  failures.push(`require 加载失败: ${error.message}`)
}

let esm
try {
  const resolved = fileURLToPath(import.meta.resolve(specifier))
  check(resolved.endsWith('.cjs'), `import 解析到 .cjs (${resolved})`)
  esm = await import(specifier)
} catch (error) {
  failures.push(`import 加载失败: ${error.message}`)
}

if (cjs) {
  assertLoadable(cjs, 'require')
  assertApplies(cjs.apply, 'require apply')
  assertApplies(cjs.default.apply, 'require default.apply')
}
if (esm) {
  assertLoadable(esm, 'import')
  assertApplies(esm.apply, 'import apply')
  assertApplies(esm.default.apply, 'import default.apply')
}

if (failures.length > 0) {
  console.error(`\n客户端入口冒烟失败：${failures.length} 项`)
  process.exit(1)
}
console.log('\n客户端入口冒烟通过')
