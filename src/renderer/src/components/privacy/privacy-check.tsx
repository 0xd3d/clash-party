import { Button, Chip } from '@heroui/react'
import SettingCard from '@renderer/components/base/base-setting-card'
import {
  exportIosRoutingSnapshot,
  exportWebRTCGuard,
  inspectPrivacyProtection,
  inspectTrafficReadiness,
  runLiveLeakCheck
} from '@renderer/utils/ipc'
import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { LiveLeakEvaluation } from '../../../../shared/liveLeakCheck'
import type { PrivacyProtectionReport } from '../../../../shared/privacyAudit'
import type { TrafficReadinessState } from '../../../../shared/trafficReadiness'
import ProtectionReport from './protection-report'
import { useProtectionRevision } from './use-protection-revision'

export default function PrivacyCheck(): React.JSX.Element {
  const { t } = useTranslation()
  const [report, setReport] = useState<PrivacyProtectionReport | null>(null)
  const [checking, setChecking] = useState(false)
  const [liveReport, setLiveReport] = useState<LiveLeakEvaluation | null>(null)
  const [liveChecking, setLiveChecking] = useState(false)
  const [liveError, setLiveError] = useState<string | null>(null)
  const [exporting, setExporting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [exportedPath, setExportedPath] = useState<string | null>(null)
  const [iosExportPath, setIosExportPath] = useState<string | null>(null)
  const [exportingIosRules, setExportingIosRules] = useState(false)
  const [readiness, setReadiness] = useState<TrafficReadinessState | null>(null)

  const [stale, setStale] = useState(false)
  const invalidate = useCallback(() => {
    setError(null)
    setReport(null)
    setLiveError(null)
    setStale(true)
  }, [])
  const revision = useProtectionRevision(invalidate)

  const inspect = async (): Promise<void> => {
    setChecking(true)
    setError(null)
    setReport(null)
    setStale(false)
    const ticket = revision.current
    try {
      const [next, trafficReadiness] = await Promise.all([
        inspectPrivacyProtection(),
        inspectTrafficReadiness()
      ])
      if (revision.current === ticket) {
        setReport(next)
        setReadiness(trafficReadiness.state)
      }
    } catch {
      if (revision.current === ticket) setError(t('privacy.error.check'))
    } finally {
      setChecking(false)
    }
  }

  const runLiveTest = async (): Promise<void> => {
    setLiveChecking(true)
    setLiveError(null)
    try {
      const result = await runLiveLeakCheck()
      setLiveReport(result)
    } catch {
      setLiveError(t('privacy.error.liveCheck'))
    } finally {
      setLiveChecking(false)
    }
  }

  const exportIosRules = async (): Promise<void> => {
    setExportingIosRules(true)
    setError(null)
    setIosExportPath(null)
    try {
      setIosExportPath(await exportIosRoutingSnapshot())
    } catch (e) {
      setError(typeof e === 'string' ? e : t('privacy.error.iosExport'))
    } finally {
      setExportingIosRules(false)
    }
  }

  const exportGuard = async (): Promise<void> => {
    setExporting(true)
    setError(null)
    setExportedPath(null)
    try {
      setExportedPath(await exportWebRTCGuard())
    } catch {
      setError(t('privacy.error.export'))
    } finally {
      setExporting(false)
    }
  }

  return (
    <SettingCard>
      <section aria-labelledby="privacy-check-title" className="flex flex-col gap-3 select-text">
        <h3 id="privacy-check-title" className="text-md font-medium">
          {t('privacy.title')}
        </h3>
        <p className="text-sm text-default-600">{t('privacy.scope')}</p>
        {readiness && (
          <p
            role="status"
            className={
              readiness === 'ready'
                ? 'text-sm text-success-700'
                : readiness === 'blocked'
                  ? 'text-sm text-danger'
                  : 'text-sm text-warning-700'
            }
          >
            {t(`privacy.readiness.${readiness}`)}
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button size="sm" color="primary" isLoading={checking} onPress={inspect}>
            {t('privacy.check')}
          </Button>
          <Button
            size="sm"
            variant="flat"
            color="primary"
            isLoading={liveChecking}
            onPress={runLiveTest}
          >
            {liveChecking ? t('privacy.liveChecking') : t('privacy.liveCheck')}
          </Button>
        </div>
        {liveError && (
          <p role="alert" className="text-sm text-danger">
            {liveError}
          </p>
        )}
        {liveReport && (
          <div className="rounded-medium border border-default-200 bg-default-50/50 p-3 flex flex-col gap-2 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-medium">{t('privacy.liveTitle')}</span>
                <Chip
                  size="sm"
                  variant="flat"
                  color={
                    !liveReport.ok
                      ? 'danger'
                      : liveReport.dns.status === 'warn' || liveReport.ipScore.status === 'warn'
                        ? 'warning'
                        : 'success'
                  }
                >
                  {!liveReport.ok
                    ? t('privacy.liveFail')
                    : liveReport.dns.status === 'warn' || liveReport.ipScore.status === 'warn'
                      ? t('privacy.liveWarn')
                      : t('privacy.livePass')}
                </Chip>
              </div>
              <span className="text-xs text-default-500">
                {liveReport.transportMode === 'tun'
                  ? t('privacy.liveModeTun')
                  : t('privacy.liveModeProxy')}
                {liveReport.checkedAt
                  ? ` · ${new Date(liveReport.checkedAt).toLocaleTimeString()}`
                  : ''}
              </span>
            </div>
            <div className="flex flex-col gap-1.5 text-xs">
              <div className="flex items-start gap-2">
                <Chip
                  size="sm"
                  variant="flat"
                  color={
                    liveReport.ipScore.status === 'pass'
                      ? 'success'
                      : liveReport.ipScore.status === 'warn'
                        ? 'warning'
                        : 'danger'
                  }
                >
                  {liveReport.ipScore.status.toUpperCase()}
                </Chip>
                <div className="min-w-0 flex-1 break-all">
                  <span className="font-medium">{t('privacy.liveExitIp')}: </span>
                  <span className="text-default-600">{liveReport.ipScore.detail}</span>
                </div>
              </div>
              <div className="flex items-start gap-2">
                <Chip
                  size="sm"
                  variant="flat"
                  color={
                    liveReport.dns.status === 'pass'
                      ? 'success'
                      : liveReport.dns.status === 'warn'
                        ? 'warning'
                        : 'danger'
                  }
                >
                  {liveReport.dns.status.toUpperCase()}
                </Chip>
                <div className="min-w-0 flex-1 break-all">
                  <span className="font-medium">{t('privacy.liveDns')}: </span>
                  <span className="text-default-600">{liveReport.dns.detail}</span>
                  {liveReport.dns.resolvers.length > 0 && (
                    <ul className="mt-1 space-y-0.5 text-default-500">
                      {liveReport.dns.resolvers.map((r) => (
                        <li key={`${r.ip}-${r.countryCode}`}>
                          {r.ip} ({r.countryCode}
                          {r.countryName ? ` / ${r.countryName}` : ''}
                          {r.asn ? `, ${r.asn}` : ''})
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
              <div className="flex items-start gap-2">
                <Chip
                  size="sm"
                  variant="flat"
                  color={liveReport.webrtc.status === 'pass' ? 'success' : 'danger'}
                >
                  {liveReport.webrtc.status.toUpperCase()}
                </Chip>
                <div className="min-w-0 flex-1 break-all">
                  <span className="font-medium">{t('privacy.liveWebrtc')}: </span>
                  <span className="text-default-600">{liveReport.webrtc.detail}</span>
                </div>
              </div>
            </div>
          </div>
        )}
        <details>
          <summary className="cursor-pointer text-sm">{t('privacy.tools')}</summary>
          <div className="flex flex-wrap gap-2 py-2">
            <Button size="sm" variant="flat" isLoading={exportingIosRules} onPress={exportIosRules}>
              {t('privacy.exportIosRules')}
            </Button>
            <Button size="sm" variant="flat" isLoading={exporting} onPress={exportGuard}>
              {t('privacy.export')}
            </Button>
            <Button
              size="sm"
              variant="flat"
              onPress={() =>
                window.open('https://browserleaks.com/ip', '_blank', 'noopener,noreferrer')
              }
            >
              {t('privacy.openTest')}
            </Button>
          </div>
          <p className="text-xs text-default-500">{t('privacy.browserNote')}</p>
        </details>
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
        {exportedPath && (
          <p role="status" className="text-sm break-all">
            {t('privacy.exported', { path: exportedPath })}
          </p>
        )}
        {iosExportPath && (
          <p role="status" className="text-sm break-all">
            {t('privacy.iosExported', { path: iosExportPath })}
          </p>
        )}
        {stale && (
          <p role="status" className="text-sm text-warning-700">
            {t('privacy.stale')}
          </p>
        )}
        {report && (
          <div aria-live="polite">
            <ProtectionReport report={report} />
          </div>
        )}
      </section>
    </SettingCard>
  )
}
