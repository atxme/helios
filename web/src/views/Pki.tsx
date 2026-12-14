import Box from '@mui/material/Box'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { Activity } from 'lucide-react'
import { CertificateDomainPanel } from '../components/CertificateDomainPanel'
import { DataRow } from '../components/DataRow'
import { SectionCard } from '../components/SectionCard'
import { TrustPanel } from '../components/TrustPanel'
import { clock } from '../overview/checks'
import type { Check } from '../overview/checks'
import type { Status, Supervision } from '../types'

/**
 * The certificates this gateway serves, and the trust it anchors to.
 *
 * The panels read their own figures. The supervision lines read the trust
 * refusals and the Astra channel from the supervision view, and say
 * « Indisponible » while it is missing rather than read as healthy.
 */

/** Refusals listed under the trust line: the newest, the rest are only counted. */
const RECENT_REFUSALS = 5

interface Props {
  status: Status | null
  /** The shell's checks, the same ones the overview shows: the supervision lines read their values from here. */
  checks: Check[]
  /** The supervision view, `null` until read. Supplies the refusal list and the Astra last success. */
  supervision: Supervision | null
}

export function PkiView({ checks, supervision }: Props) {
  const trust = checks.find(check => check.id === 'trust')
  const astra = checks.find(check => check.id === 'astra')
  const recent = supervision?.trust_refusals.recent.slice(0, RECENT_REFUSALS) ?? []
  const lastSuccess = supervision
    ? supervision.astra_channel.last_success_unix === null
      ? 'Jamais'
      : clock(supervision.astra_channel.last_success_unix)
    : 'Indisponible'

  return (
    <Stack spacing={2.5}>
      <CertificateDomainPanel />

      <TrustPanel />

      <SectionCard title="Supervision" icon={Activity} accent="tertiary.main">
        <Box>
          <DataRow label="Refus de trust update" value={<span>{trust?.value ?? 'Indisponible'}</span>} />
          {recent.length > 0 && (
            <Typography variant="body2" sx={{ color: 'text.secondary', mt: 1 }}>
              Derniers refus
            </Typography>
          )}
          {recent.map((refusal, index) => (
            <DataRow
              key={`${refusal.at_unix}-${refusal.public_key}-${index}`}
              label={refusal.peer ?? refusal.public_key.slice(0, 8)}
              value={<span>{`${refusal.class} · ${clock(refusal.at_unix)}`}</span>}
            />
          ))}
          <DataRow
            label="Canal Astra"
            value={
              <>
                <span>{astra?.value ?? 'Indisponible'}</span>
                {astra && (
                  <Typography component="span" variant="body2" sx={{ color: 'text.secondary', ml: 1.5 }}>
                    {astra.detail}
                  </Typography>
                )}
              </>
            }
          />
          <DataRow label="Dernier succès Astra" value={<span>{lastSuccess}</span>} />
        </Box>
      </SectionCard>
    </Stack>
  )
}
