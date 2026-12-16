/**
 * 已知坏版本台账（bad-versions.json）。
 *
 * 存在理由：2026-12-09 rust-anything 5.2.0 是上游坏包（Windows 平台二进制从未发布）。
 * 光把这次升级判成 ok:false 还不够 —— 下一次审计仍会把它报成 outdated，下一次自动
 * 更新仍会再去装一遍，于是环境每跑一轮就坏一次、再被人工回滚一次。判断必须**记住**。
 *
 * 判据只写一份：`verifiedInstalled === false && 命令成功` 才算「装过、坏了」。
 * 命令本身失败（网络/占用）不记 —— 那不是包的错，记下来会永久封杀一个好版本。
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { DATA_ROOT } from './update.js'

const FILE = join(DATA_ROOT, 'bad-versions.json')

const key = (name, version) => `${name}@${version}`

export function loadBadVersions() {
  try {
    const doc = JSON.parse(readFileSync(FILE, 'utf8'))
    return doc && typeof doc === 'object' ? doc : {}
  } catch { return {} }
}

/** 这个 (name, version) 是否已被实测证明装不成。 */
export function isKnownBad(name, version) {
  if (!name || !version) return false
  const all = loadBadVersions()
  return Boolean(all[key(name, version)])
}

/**
 * 记一条。只在「命令成功但实测未生效」时调用 —— 这是唯一能证明
 * 「上游这个版本在这台机器上装不成」的证据。
 */
export function markBadVersion(name, version, reason, extra = {}) {
  if (!name || !version) return false
  try {
    const all = loadBadVersions()
    const k = key(name, version)
    // 同一条重复出现时累加次数：次数本身就是「上游一直没修」的证据。
    const prev = all[k] || {}
    all[k] = {
      name, version, reason: reason || 'unknown',
      firstSeenAt: prev.firstSeenAt || new Date().toISOString(),
      lastTriedAt: new Date().toISOString(),
      attempts: (prev.attempts || 0) + 1,
      ...(extra.missingPlatformPackages ? { missingPlatformPackages: extra.missingPlatformPackages } : {}),
      ...(extra.platform ? { platform: extra.platform } : {}),
    }
    mkdirSync(dirname(FILE), { recursive: true })
    writeFileSync(FILE, JSON.stringify(all, null, 2), 'utf8')
    return true
  } catch { return false }
}

export const BAD_VERSIONS_PATH = FILE
