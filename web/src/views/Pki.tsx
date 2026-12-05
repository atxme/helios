import Box from '@mui/material/Box'
import Stack from '@mui/material/Stack'
import { Activity } from 'lucide-react'
import { CertificateDomainPanel } from '../components/CertificateDomainPanel'
import { DataRow } from '../components/DataRow'
import { SectionCard } from '../components/SectionCard'
import { TrustPanel } from '../components/TrustPanel'
import type { Status } from '../types'

/**
 * The certificates this gateway serves, and the trust it anchors to.
 *
 * Every figure here is read by the panel that shows it, so the view takes no
 * data of its own. The supervision lines name the two channels that the
 * daemon does not yet report on: until it does, they say so rather than read
 * as healthy.
 */

interface Props {
  status: Status | null
}

export function PkiView(_props: Props) {
  return (
    <Stack spacing={2.5}>
      <CertificateDomainPanel />

      <TrustPanel />

      <SectionCard title="Supervision" icon={Activity} accent="tertiary.main">
        <Box>
          <DataRow label="Refus de trust update" value="Indisponible" />
          <DataRow label="Canal Astra" value="Indisponible" />
        </Box>
      </SectionCard>
    </Stack>
  )
}
