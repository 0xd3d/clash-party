import React, { useEffect, useState } from 'react'
import {
  Button,
  Chip,
  Input,
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
  Tab,
  Tabs
} from '@heroui/react'
import { QRCodeSVG } from 'qrcode.react'
import { toast } from '@renderer/components/base/toast'
import {
  exportPortableBundleFile,
  importPortableBundleFile,
  startPortableLanSync,
  stopPortableLanSync,
  type ActiveLanSyncSession
} from '@renderer/utils/ipc'

interface Props {
  initialDropFilePath?: string | null
  onClose: () => void
  onImported?: () => void
}

const PortableSyncModal: React.FC<Props> = ({ initialDropFilePath, onClose, onImported }) => {
  const [activeTab, setActiveTab] = useState<string>(initialDropFilePath ? 'import' : 'qr')
  const [passphrase, setPassphrase] = useState('')
  const [importPassphrase, setImportPassphrase] = useState('')
  const [pendingImportPath, setPendingImportPath] = useState<string | null>(
    initialDropFilePath ?? null
  )
  const [needsImportPassphrase, setNeedsImportPassphrase] = useState(false)
  const [busy, setBusy] = useState(false)
  const [lanSession, setLanSession] = useState<ActiveLanSyncSession | null>(null)
  const [remainingSec, setRemainingSec] = useState(0)
  const [lanStatusText, setLanStatusText] = useState<string | null>(null)

  useEffect(() => {
    const handler = (_event: unknown, rawPayload: unknown): void => {
      const payload =
        rawPayload && typeof rawPayload === 'object' ? (rawPayload as { status?: string }) : null
      if (payload?.status === 'consumed') {
        setLanSession(null)
        setLanStatusText('手机端已完成拉取，一次性同步服务已自动关闭。')
        toast.success('跨端配置已成功同步到对端设备')
      } else if (payload?.status === 'expired') {
        setLanSession(null)
        setLanStatusText('同步二维码已过期并自动关闭，如需同步请重新生成。')
      }
    }
    window.electron.ipcRenderer.on('portableLanSyncUpdated', handler)
    return () => {
      window.electron.ipcRenderer.removeListener('portableLanSyncUpdated', handler)
      void stopPortableLanSync()
    }
  }, [])

  useEffect(() => {
    if (!lanSession) {
      setRemainingSec(0)
      return
    }
    const updateRemaining = (): void => {
      const diff = Math.max(
        0,
        Math.ceil((new Date(lanSession.expiresAt).getTime() - Date.now()) / 1000)
      )
      setRemainingSec(diff)
    }
    updateRemaining()
    const timer = setInterval(updateRemaining, 1000)
    return () => clearInterval(timer)
  }, [lanSession])

  const handleStartQr = async (): Promise<void> => {
    if (passphrase.trim() && passphrase.trim().length < 4) {
      toast.warning('可选口令至少需要 4 个字符')
      return
    }
    setBusy(true)
    setLanStatusText(null)
    try {
      const session = await startPortableLanSync({
        passphrase: passphrase.trim() || undefined,
        ttlSeconds: 90
      })
      setLanSession(session)
    } catch (error) {
      toast.error(String(error))
    } finally {
      setBusy(false)
    }
  }

  const handleStopQr = async (): Promise<void> => {
    await stopPortableLanSync()
    setLanSession(null)
    setLanStatusText('已手动停止局域网同步服务。')
  }

  const handleExportFile = async (): Promise<void> => {
    if (passphrase.trim() && passphrase.trim().length < 4) {
      toast.warning('可选口令至少需要 4 个字符')
      return
    }
    setBusy(true)
    try {
      const result = await exportPortableBundleFile({
        passphrase: passphrase.trim() || undefined
      })
      if (result) {
        toast.success(
          `已导出${result.encrypted ? '加密' : ''}便携包（${result.proxyCount} 个节点，${result.groupCount} 个策略组，${result.ruleCount} 条自定义规则）`
        )
      }
    } catch (error) {
      toast.error(String(error))
    } finally {
      setBusy(false)
    }
  }

  const handleImportFile = async (overridePath?: string): Promise<void> => {
    setBusy(true)
    try {
      const result = await importPortableBundleFile({
        filePath: overridePath ?? pendingImportPath ?? undefined,
        passphrase: importPassphrase.trim() || undefined
      })
      if (result.canceled) return
      if (result.needsPassphrase) {
        setPendingImportPath(result.filePath ?? null)
        setNeedsImportPassphrase(true)
        toast.info('该便携包已加密，请输入解密口令后继续导入')
        return
      }
      setNeedsImportPassphrase(false)
      setPendingImportPath(null)
      setImportPassphrase('')
      toast.success(
        `增量合并完成：新增 ${result.addedProxies?.length ?? 0} / 更新 ${result.updatedProxies?.length ?? 0} 个节点，新增 ${result.addedGroups?.length ?? 0} / 更新 ${result.updatedGroups?.length ?? 0} 个策略组，新增 ${result.addedRules?.length ?? 0} 条规则（本机防泄漏与进程分流规则已保留）`
      )
      onImported?.()
      onClose()
    } catch (error) {
      toast.error(String(error))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      backdrop="blur"
      isOpen
      onOpenChange={(open) => {
        if (!open) {
          void stopPortableLanSync()
          onClose()
        }
      }}
      size="lg"
    >
      <ModalContent>
        <ModalHeader className="flex flex-col gap-1">
          <span>跨端便携同步（增量合并 / 加密 / 扫码）</span>
          <span className="text-xs font-normal text-foreground-500">
            只同步节点、策略组与自定义规则，自动保留各端防泄漏与平台专属规则
          </span>
        </ModalHeader>
        <ModalBody>
          <Tabs
            selectedKey={activeTab}
            onSelectionChange={(key) => setActiveTab(String(key))}
            fullWidth
          >
            <Tab key="qr" title="局域网扫码发给手机">
              <div className="flex flex-col gap-3 pt-2">
                <Input
                  size="sm"
                  type="password"
                  label="额外口令加密（可选，留空则仅用二维码内一次性密钥加密）"
                  placeholder="可选，至少 4 位"
                  value={passphrase}
                  onValueChange={setPassphrase}
                  isDisabled={Boolean(lanSession)}
                />
                {lanSession ? (
                  <div className="flex flex-col items-center gap-3 rounded-xl border border-default-200 bg-content2 p-4">
                    <div className="rounded-lg bg-white p-3">
                      <QRCodeSVG value={lanSession.uri} size={196} level="M" />
                    </div>
                    <div className="flex flex-wrap items-center justify-center gap-2 text-xs">
                      <Chip size="sm" color="primary" variant="flat">
                        局域网 {lanSession.lanIp}:{lanSession.port}
                      </Chip>
                      <Chip size="sm" color="warning" variant="flat">
                        剩余 {remainingSec}s（一次性有效）
                      </Chip>
                      {lanSession.requiresPassphrase && (
                        <Chip size="sm" color="secondary" variant="flat">
                          需输入口令解密
                        </Chip>
                      )}
                    </div>
                    <p className="text-center text-xs text-foreground-500">
                      打开 iPhone 版 Clash Party → 配置
                      →「扫码局域网同步」，扫描上方二维码即可增量合并。
                    </p>
                    <Button size="sm" color="danger" variant="flat" onPress={handleStopQr}>
                      停止局域网共享
                    </Button>
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    <Button color="primary" isLoading={busy} onPress={handleStartQr}>
                      生成 90 秒一次性同步二维码
                    </Button>
                    {lanStatusText && (
                      <p className="text-xs text-foreground-500">{lanStatusText}</p>
                    )}
                  </div>
                )}
              </div>
            </Tab>

            <Tab key="export" title="导出便携包">
              <div className="flex flex-col gap-3 pt-2">
                <Input
                  size="sm"
                  type="password"
                  label="加密口令（推荐填写，使用 AES-256-GCM + PBKDF2 加密）"
                  placeholder="留空导出明文 .cpbundle，填写则导出加密 .cpbundle.enc"
                  value={passphrase}
                  onValueChange={setPassphrase}
                />
                <p className="text-xs text-foreground-500">
                  导出包内仅包含共享节点、策略组、平台无关自定义规则与隐私偏好，可在 Mac / Windows /
                  iOS 之间互相增量导入。
                </p>
                <Button color="primary" isLoading={busy} onPress={handleExportFile}>
                  {passphrase.trim() ? '导出加密便携包 (.cpbundle.enc)' : '导出便携包 (.cpbundle)'}
                </Button>
              </div>
            </Tab>

            <Tab key="import" title="增量导入">
              <div className="flex flex-col gap-3 pt-2">
                {pendingImportPath && (
                  <div className="rounded-lg bg-content2 px-3 py-2 text-xs text-foreground-600 break-all">
                    待导入文件：{pendingImportPath}
                  </div>
                )}
                {(needsImportPassphrase || pendingImportPath) && (
                  <Input
                    size="sm"
                    type="password"
                    label="解密口令（若导入加密包必填）"
                    placeholder="输入导出时设置的口令"
                    value={importPassphrase}
                    onValueChange={setImportPassphrase}
                  />
                )}
                <p className="text-xs text-foreground-500">
                  增量导入仅更新或新增节点、策略组与自定义规则，不会覆盖本机的 PROCESS-NAME
                  进程直连、RULE-SET 及防泄漏 DNS 配置。
                </p>
                <div className="flex gap-2">
                  <Button color="primary" isLoading={busy} onPress={() => void handleImportFile()}>
                    {pendingImportPath ? '确认解密并增量合并' : '选择便携包文件并增量合并'}
                  </Button>
                  {pendingImportPath && (
                    <Button
                      variant="flat"
                      onPress={() => {
                        setPendingImportPath(null)
                        setNeedsImportPassphrase(false)
                        setImportPassphrase('')
                      }}
                    >
                      重选文件
                    </Button>
                  )}
                </div>
              </div>
            </Tab>
          </Tabs>
        </ModalBody>
        <ModalFooter>
          <Button
            size="sm"
            variant="light"
            onPress={() => {
              void stopPortableLanSync()
              onClose()
            }}
          >
            关闭
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  )
}

export default PortableSyncModal
