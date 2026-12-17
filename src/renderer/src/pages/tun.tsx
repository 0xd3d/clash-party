import { Button, Divider, Input, Switch, Tab, Tabs } from '@heroui/react'
import BasePage from '@renderer/components/base/base-page'
import { showErrorSync } from '@renderer/utils/error-display'
import SettingCard from '@renderer/components/base/base-setting-card'
import SettingItem from '@renderer/components/base/base-setting-item'
import { useControledMihomoConfig } from '@renderer/hooks/use-controled-mihomo-config'
import {
  grantTunPermissions,
  configureNetworkProtection,
  syncBootLeakPolicy,
  inspectWindowsBootLeakGuard,
  installWindowsBootLeakGuard,
  disableWindowsBootLeakGuard,
  uninstallWindowsBootLeakGuard,
  type WindowsBootLeakGuardStatus,
  restartCore,
  setupFirewall,
  mihomoHotReloadConfig
} from '@renderer/utils/ipc'
import { platform } from '@renderer/utils/init'
import { ipCIDRValidator, isIPv4 } from '@renderer/utils/validate'
import React, { Key, useEffect, useState } from 'react'
import { useAppConfig } from '@renderer/hooks/use-app-config'
import { MdDeleteForever } from 'react-icons/md'
import { useTranslation } from 'react-i18next'
import PrivacyCheck from '@renderer/components/privacy/privacy-check'
import ProtectionSetup from '@renderer/components/privacy/protection-setup'
import { DEFAULT_MIHOMO_TUN_CONFIG, getDefaultMihomoTunDevice } from '../../../shared/appConfig'

const Tun: React.FC = () => {
  const { t } = useTranslation()
  const { controledMihomoConfig, patchControledMihomoConfig } = useControledMihomoConfig()
  const { appConfig, patchAppConfig } = useAppConfig()
  const {
    networkProtection = false,
    networkProtectionProxyGroup = '',
    networkProtectionPublicUDP = true,
    autoSetDNS = true,
    macBootLeakGuard = true,
    windowsBootLeakGuard = true,
    systemDNSAddress = '127.0.0.1',
    systemDNSRestoreMode = 'original'
  } = appConfig || {}
  const [winBootStatus, setWinBootStatus] = useState<WindowsBootLeakGuardStatus | null>(null)
  const [winBootNeedsAdmin, setWinBootNeedsAdmin] = useState(false)
  const [winBootBusy, setWinBootBusy] = useState(false)
  const refreshWinBootStatus = async (): Promise<void> => {
    if (platform !== 'win32') return
    try {
      const next = await inspectWindowsBootLeakGuard()
      setWinBootStatus(next)
      setWinBootNeedsAdmin(false)
    } catch {
      setWinBootStatus(null)
      setWinBootNeedsAdmin(true)
    }
  }
  useEffect(() => {
    void refreshWinBootStatus()
  }, [networkProtection, windowsBootLeakGuard])
  const [protectionTargetInput, setProtectionTargetInput] = useState(networkProtectionProxyGroup)
  const [protectionUDP, setProtectionUDP] = useState(networkProtectionPublicUDP)
  const [protectionBusy, setProtectionBusy] = useState(false)
  useEffect(() => {
    setProtectionTargetInput(networkProtectionProxyGroup)
    setProtectionUDP(networkProtectionPublicUDP)
  }, [networkProtectionProxyGroup, networkProtectionPublicUDP])
  const applyProtection = async (enabled: boolean): Promise<void> => {
    setProtectionBusy(true)
    try {
      await configureNetworkProtection({
        enabled,
        proxyGroup: protectionTargetInput,
        protectPublicUDP: protectionUDP
      })
    } catch (error) {
      showErrorSync(error, t('common.error.updateCoreConfigFailed'))
    } finally {
      setProtectionBusy(false)
    }
  }
  const [systemDNSAddressInput, setSystemDNSAddressInput] = useState(systemDNSAddress)
  const [savingSystemDNSAddress, setSavingSystemDNSAddress] = useState(false)
  useEffect(() => {
    setSystemDNSAddressInput(systemDNSAddress)
  }, [systemDNSAddress])
  const normalizedSystemDNSAddress = systemDNSAddressInput.trim()
  const hasInvalidSystemDNSAddress =
    normalizedSystemDNSAddress !== '::1' &&
    !(isIPv4(normalizedSystemDNSAddress).ok && normalizedSystemDNSAddress.startsWith('127.'))
  const saveSystemDNSAddress = async (): Promise<void> => {
    if (hasInvalidSystemDNSAddress || normalizedSystemDNSAddress === systemDNSAddress) return
    setSavingSystemDNSAddress(true)
    try {
      await patchAppConfig({ systemDNSAddress: normalizedSystemDNSAddress })
      await mihomoHotReloadConfig()
    } catch (error) {
      showErrorSync(error, t('common.error.updateCoreConfigFailed'))
    } finally {
      setSavingSystemDNSAddress(false)
    }
  }
  const { tun } = controledMihomoConfig || {}
  const [loading, setLoading] = useState(false)
  const {
    device = getDefaultMihomoTunDevice(platform),
    stack = DEFAULT_MIHOMO_TUN_CONFIG.stack,
    'auto-route': autoRoute = DEFAULT_MIHOMO_TUN_CONFIG['auto-route'],
    'auto-redirect': autoRedirect = DEFAULT_MIHOMO_TUN_CONFIG['auto-redirect'],
    'auto-detect-interface': autoDetectInterface = DEFAULT_MIHOMO_TUN_CONFIG[
      'auto-detect-interface'
    ],
    'dns-hijack': dnsHijack = DEFAULT_MIHOMO_TUN_CONFIG['dns-hijack'],
    'route-exclude-address': routeExcludeAddress = DEFAULT_MIHOMO_TUN_CONFIG[
      'route-exclude-address'
    ],
    'strict-route': strictRoute = DEFAULT_MIHOMO_TUN_CONFIG['strict-route'],
    mtu = DEFAULT_MIHOMO_TUN_CONFIG.mtu
  } = tun || {}
  const [changed, setChanged] = useState(false)
  const [values, originSetValues] = useState({
    device,
    stack,
    autoRoute,
    autoRedirect,
    autoDetectInterface,
    dnsHijack,
    strictRoute,
    routeExcludeAddress,
    mtu: Math.min(Math.max(mtu || 1500, 1), 65535)
  })
  useEffect(() => {
    if (changed) return
    const saved = tun ?? {}
    originSetValues({
      device: saved.device ?? getDefaultMihomoTunDevice(platform),
      stack: saved.stack ?? DEFAULT_MIHOMO_TUN_CONFIG.stack,
      autoRoute: saved['auto-route'] ?? DEFAULT_MIHOMO_TUN_CONFIG['auto-route'],
      autoRedirect: saved['auto-redirect'] ?? DEFAULT_MIHOMO_TUN_CONFIG['auto-redirect'],
      autoDetectInterface:
        saved['auto-detect-interface'] ?? DEFAULT_MIHOMO_TUN_CONFIG['auto-detect-interface'],
      dnsHijack: saved['dns-hijack'] ?? DEFAULT_MIHOMO_TUN_CONFIG['dns-hijack'],
      strictRoute: saved['strict-route'] ?? DEFAULT_MIHOMO_TUN_CONFIG['strict-route'],
      routeExcludeAddress:
        saved['route-exclude-address'] ?? DEFAULT_MIHOMO_TUN_CONFIG['route-exclude-address'],
      mtu: Math.min(Math.max(saved.mtu || 1500, 1), 65535)
    })
  }, [tun, changed])
  const setValues = (v: typeof values): void => {
    originSetValues(v)
    setChanged(true)
  }
  const normalizedRouteExcludeAddress = values.routeExcludeAddress
    .map((address) => address.trim())
    .filter(Boolean)
  const hasInvalidExcludeAddress = normalizedRouteExcludeAddress.some(
    (address) => !ipCIDRValidator(address)
  )
  const excludeAddressInputs = hasInvalidExcludeAddress
    ? values.routeExcludeAddress
    : [...values.routeExcludeAddress, '']
  const getExcludeAddressError = (address: string): string | undefined => {
    const trimmedAddress = address.trim()
    if (trimmedAddress === '' || ipCIDRValidator(trimmedAddress)) return undefined
    return t('tun.excludeAddress.invalid')
  }

  const handleExcludeAddressChange = (value: string, index: number): void => {
    const newExcludeAddresses = [...values.routeExcludeAddress]
    if (index === newExcludeAddresses.length) {
      if (value.trim() !== '') {
        newExcludeAddresses.push(value)
      }
    } else {
      if (value.trim() === '') {
        newExcludeAddresses.splice(index, 1)
      } else {
        newExcludeAddresses[index] = value
      }
    }
    setValues({ ...values, routeExcludeAddress: newExcludeAddresses })
  }

  const onSave = async (patch: Partial<IMihomoConfig>): Promise<void> => {
    // 内核的 PATCH /configs 里 tun.enable 是非指针 bool：请求体带了 tun 却没带 enable
    // 就会被解析成 false，ReCreateTun 随即把虚拟网卡拆掉。必须显式带上当前开关状态。
    const tunPatch = { enable: tun?.enable ?? false, ...patch.tun }
    if (hasInvalidExcludeAddress) {
      // 存在非法条目时不覆盖已保存的排除地址，避免静默丢弃用户数据；其它 TUN 设置照常保存
      delete tunPatch['route-exclude-address']
    } else {
      // 全部合法：写入去空格、去空项后的列表
      tunPatch['route-exclude-address'] = normalizedRouteExcludeAddress
    }
    try {
      await patchControledMihomoConfig({ ...patch, tun: tunPatch })
      await restartCore()
    } catch (e) {
      showErrorSync(e, t('common.error.updateCoreConfigFailed'))
    } finally {
      setChanged(false)
    }
  }

  return (
    <>
      <BasePage
        title={t('tun.title')}
        header={
          changed && (
            <Button
              size="sm"
              className="app-nodrag"
              color="primary"
              onPress={() =>
                onSave({
                  tun: {
                    device: values.device,
                    stack: values.stack,
                    'auto-route': values.autoRoute,
                    'auto-redirect': values.autoRedirect,
                    'auto-detect-interface': values.autoDetectInterface,
                    'dns-hijack': values.dnsHijack,
                    'strict-route': values.strictRoute,
                    'route-exclude-address': values.routeExcludeAddress,
                    mtu: values.mtu
                  }
                })
              }
            >
              {t('common.save')}
            </Button>
          )
        }
      >
        {(platform === 'darwin' || platform === 'win32') && (
          <ProtectionSetup onApplied={() => setChanged(false)} />
        )}
        <PrivacyCheck />
        {platform === 'darwin' && (
          <SettingCard>
            <SettingItem title={t('tun.bootLeakGuard.title')} divider>
              <Switch
                size="sm"
                isSelected={macBootLeakGuard !== false}
                onValueChange={async (enabled) => {
                  try {
                    await patchAppConfig({ macBootLeakGuard: enabled })
                    await syncBootLeakPolicy()
                  } catch (e) {
                    showErrorSync(e)
                  }
                }}
              />
            </SettingItem>
            <p className="text-xs text-default-500">{t('tun.bootLeakGuard.hint')}</p>
          </SettingCard>
        )}
        {platform === 'win32' && (
          <SettingCard>
            <SettingItem title={t('tun.windowsBootLeakGuard.title')} divider>
              <div className="flex items-center gap-2">
                {winBootStatus?.serviceInstalled && (
                  <Button
                    size="sm"
                    variant="flat"
                    color="warning"
                    isDisabled={winBootBusy}
                    onPress={async () => {
                      setWinBootBusy(true)
                      try {
                        await patchAppConfig({ windowsBootLeakGuard: false })
                        const next = await uninstallWindowsBootLeakGuard()
                        setWinBootStatus(next)
                        setWinBootNeedsAdmin(false)
                      } catch (e) {
                        showErrorSync(e)
                      } finally {
                        setWinBootBusy(false)
                      }
                    }}
                  >
                    {t('tun.windowsBootLeakGuard.uninstall')}
                  </Button>
                )}
                <Switch
                  size="sm"
                  isDisabled={winBootBusy}
                  isSelected={
                    winBootStatus
                      ? winBootStatus.serviceInstalled && !winBootStatus.disabled
                      : windowsBootLeakGuard !== false
                  }
                  onValueChange={async (enabled) => {
                    setWinBootBusy(true)
                    try {
                      await patchAppConfig({ windowsBootLeakGuard: enabled })
                      const next = enabled
                        ? await installWindowsBootLeakGuard()
                        : await disableWindowsBootLeakGuard()
                      setWinBootStatus(next)
                      setWinBootNeedsAdmin(false)
                    } catch (e) {
                      showErrorSync(e)
                    } finally {
                      setWinBootBusy(false)
                    }
                  }}
                />
              </div>
            </SettingItem>
            <p className="text-xs text-default-500">
              {winBootNeedsAdmin
                ? t('tun.windowsBootLeakGuard.statusNeedsAdmin')
                : winBootStatus?.serviceInstalled && !winBootStatus.disabled
                  ? t('tun.windowsBootLeakGuard.statusActive', {
                      count: winBootStatus.bootFilterCount
                    })
                  : winBootStatus?.serviceInstalled
                    ? t('tun.windowsBootLeakGuard.statusDisabled')
                    : t('tun.windowsBootLeakGuard.statusNotInstalled')}
            </p>
            <p className="text-xs text-default-500">{t('tun.windowsBootLeakGuard.hint')}</p>
          </SettingCard>
        )}
        {(platform === 'darwin' || platform === 'win32') && (
          <SettingCard>
            <SettingItem title={t('tun.protection.title')} divider>
              <Switch
                size="sm"
                isSelected={networkProtection}
                isDisabled={protectionBusy}
                onValueChange={(enabled) => void applyProtection(enabled)}
              />
            </SettingItem>
            <p className="text-xs text-default-500">{t('tun.protection.hint')}</p>
            <SettingItem title={t('tun.protection.target')}>
              <Input
                size="sm"
                className="w-56"
                value={protectionTargetInput}
                placeholder={t('tun.protection.autoTarget')}
                onValueChange={setProtectionTargetInput}
              />
            </SettingItem>
            <SettingItem title={t('tun.protection.publicUDP')}>
              <Switch
                size="sm"
                isSelected={protectionUDP}
                isDisabled={protectionBusy}
                onValueChange={setProtectionUDP}
              />
            </SettingItem>
            <p className="text-xs text-default-500">{t('tun.protection.udpHint')}</p>
            {networkProtection && (
              <Button
                size="sm"
                isLoading={protectionBusy}
                onPress={() => void applyProtection(true)}
              >
                {t('common.save')}
              </Button>
            )}
            {!networkProtection && (
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  color="primary"
                  isLoading={protectionBusy}
                  onPress={async () => {
                    setProtectionBusy(true)
                    try {
                      await patchAppConfig({
                        networkProtectionProxyGroup: protectionTargetInput.trim(),
                        networkProtectionPublicUDP: protectionUDP
                      })
                    } catch (error) {
                      showErrorSync(error, t('common.error.updateCoreConfigFailed'))
                    } finally {
                      setProtectionBusy(false)
                    }
                  }}
                >
                  {t('common.save')}
                </Button>
                <Button
                  size="sm"
                  isLoading={protectionBusy}
                  onPress={() => void applyProtection(false)}
                >
                  {t('tun.protection.recover')}
                </Button>
              </div>
            )}
          </SettingCard>
        )}
        <SettingCard className="tun-settings">
          {platform === 'win32' && (
            <SettingItem title={t('tun.firewall.title')} divider>
              <Button
                size="sm"
                color="primary"
                isLoading={loading}
                onPress={async () => {
                  setLoading(true)
                  try {
                    await setupFirewall()
                    new Notification(t('tun.notifications.firewallResetSuccess'))
                    await restartCore()
                  } catch (e) {
                    showErrorSync(e, t('common.error.firewallSetupFailed'))
                  } finally {
                    setLoading(false)
                  }
                }}
              >
                {t('tun.firewall.reset')}
              </Button>
            </SettingItem>
          )}
          {platform !== 'win32' && (
            <SettingItem title={t('tun.core.title')} divider>
              <Button
                size="sm"
                color="primary"
                onPress={async () => {
                  try {
                    await grantTunPermissions()
                    new Notification(t('tun.notifications.coreAuthSuccess'))
                    await restartCore()
                  } catch (e) {
                    showErrorSync(e, t('common.error.coreAuthFailed'))
                  }
                }}
              >
                {t('tun.core.auth')}
              </Button>
            </SettingItem>
          )}
          {platform === 'darwin' && (
            <>
              <SettingItem title={t('tun.dns.autoSet')} divider>
                <Switch
                  size="sm"
                  isSelected={autoSetDNS}
                  isDisabled={networkProtection}
                  onValueChange={async (v) => {
                    try {
                      await patchAppConfig({ autoSetDNS: v })
                      await mihomoHotReloadConfig()
                    } catch (error) {
                      showErrorSync(error, t('common.error.updateCoreConfigFailed'))
                    }
                  }}
                />
              </SettingItem>
              {autoSetDNS && (
                <>
                  <SettingItem title={t('tun.dns.address')}>
                    <div className="flex gap-2">
                      {normalizedSystemDNSAddress !== systemDNSAddress && (
                        <Button
                          size="sm"
                          color="primary"
                          isDisabled={hasInvalidSystemDNSAddress}
                          isLoading={savingSystemDNSAddress}
                          onPress={saveSystemDNSAddress}
                        >
                          {t('common.save')}
                        </Button>
                      )}
                      <Input
                        size="sm"
                        className="w-48"
                        aria-label={t('tun.dns.address')}
                        placeholder="127.0.0.1"
                        value={systemDNSAddressInput}
                        isInvalid={hasInvalidSystemDNSAddress}
                        onValueChange={setSystemDNSAddressInput}
                        onBlur={() => setSystemDNSAddressInput(normalizedSystemDNSAddress)}
                      />
                    </div>
                  </SettingItem>
                  {hasInvalidSystemDNSAddress && (
                    <div className="mt-1 text-right text-xs text-danger">
                      {t('tun.dns.addressInvalid')}
                    </div>
                  )}
                  <div className="mt-2 text-xs text-default-500">{t('tun.dns.readyHint')}</div>
                  <Divider className="my-2" />
                  <SettingItem title={t('tun.dns.restoreMode')}>
                    <Tabs
                      size="sm"
                      color="primary"
                      selectedKey={systemDNSRestoreMode}
                      onSelectionChange={async (key: Key) => {
                        if (key === 'original' || key === 'automatic') {
                          await patchAppConfig({ systemDNSRestoreMode: key })
                        }
                      }}
                    >
                      <Tab key="original" title={t('tun.dns.restoreOriginal')} />
                      <Tab key="automatic" title={t('tun.dns.restoreAutomatic')} />
                    </Tabs>
                  </SettingItem>
                  <div className="mt-2 text-xs text-default-500">{t('tun.dns.restoreHint')}</div>
                  <Divider className="my-2" />
                </>
              )}
            </>
          )}

          <SettingItem title={t('tun.stack.title')} divider>
            <Tabs
              size="sm"
              color="primary"
              selectedKey={values.stack}
              onSelectionChange={(key: Key) => setValues({ ...values, stack: key as TunStack })}
            >
              <Tab key="gvisor" title="gVisor" />
              <Tab key="mixed" title="Mixed" />
              <Tab key="system" title="System" />
              <Tab key="mips" title="Mips" />
            </Tabs>
          </SettingItem>
          <SettingItem title={t('tun.device.title')} divider>
            <Input
              size="sm"
              className="w-25"
              value={values.device}
              placeholder={getDefaultMihomoTunDevice(platform)}
              onValueChange={(v) => {
                setValues({ ...values, device: v })
              }}
            />
          </SettingItem>

          <SettingItem title={t('tun.strictRoute')} divider>
            <Switch
              size="sm"
              isSelected={values.strictRoute}
              onValueChange={(v) => {
                setValues({ ...values, strictRoute: v })
              }}
            />
          </SettingItem>
          <SettingItem title={t('tun.autoRoute')} divider>
            <Switch
              size="sm"
              isSelected={values.autoRoute}
              onValueChange={(v) => {
                setValues({ ...values, autoRoute: v })
              }}
            />
          </SettingItem>
          {platform === 'linux' && (
            <SettingItem title={t('tun.autoRedirect')} divider>
              <Switch
                size="sm"
                isSelected={values.autoRedirect}
                onValueChange={(v) => {
                  setValues({ ...values, autoRedirect: v })
                }}
              />
            </SettingItem>
          )}
          <SettingItem title={t('tun.autoDetectInterface')} divider>
            <Switch
              size="sm"
              isSelected={values.autoDetectInterface}
              onValueChange={(v) => {
                setValues({ ...values, autoDetectInterface: v })
              }}
            />
          </SettingItem>
          <SettingItem title="MTU" divider>
            <Input
              size="sm"
              type="number"
              className="w-25"
              value={values.mtu.toString()}
              min={1}
              onValueChange={(v) => {
                setValues({
                  ...values,
                  mtu: Math.min(Math.max(parseInt(v) || 1500, 1), 65535)
                })
              }}
            />
          </SettingItem>
          <SettingItem title={t('tun.dnsHijack')} divider>
            <Input
              size="sm"
              className="w-[50%]"
              value={values.dnsHijack.join(',')}
              onValueChange={(v) => {
                const arr = v !== '' ? v.split(',') : []
                setValues({ ...values, dnsHijack: arr })
              }}
            />
          </SettingItem>
          <div className="flex flex-col items-stretch">
            <h3 className="mb-2">{t('tun.excludeAddress.title')}</h3>
            {excludeAddressInputs.map((address, index) => (
              <div key={index} className="mb-2 flex">
                <Input
                  fullWidth
                  size="sm"
                  placeholder={t('tun.excludeAddress.placeholder')}
                  value={address}
                  isInvalid={Boolean(getExcludeAddressError(address))}
                  errorMessage={getExcludeAddressError(address)}
                  onValueChange={(v) => handleExcludeAddressChange(v, index)}
                />
                {index < values.routeExcludeAddress.length && (
                  <Button
                    className="ml-2"
                    size="sm"
                    variant="flat"
                    color="warning"
                    onPress={() => handleExcludeAddressChange('', index)}
                  >
                    <MdDeleteForever className="text-lg" />
                  </Button>
                )}
              </div>
            ))}
            {hasInvalidExcludeAddress && (
              <div className="px-1 text-xs text-danger">{t('tun.excludeAddress.notSaved')}</div>
            )}
          </div>
        </SettingCard>
      </BasePage>
    </>
  )
}

export default Tun
