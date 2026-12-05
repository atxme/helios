import Box from '@mui/material/Box'
import Chip from '@mui/material/Chip'
import Skeleton from '@mui/material/Skeleton'
import Stack from '@mui/material/Stack'
import { Fingerprint } from 'lucide-react'
import { useEffect, useState } from 'react'
import { fetchTrust } from '../api'
import { MONO_FONT } from '../theme'
import { DataRow } from './DataRow'
import { KnownLimit } from './KnownLimit'
import { SectionCard } from './SectionCard'
import type { Trust } from '../types'

export function TrustPanel() {
  const [trust, setTrust] = useState<Trust | null>(null)
  const [error, setError] = useState(false)

  useEffect(() => {
    fetchTrust()
      .then(setTrust)
      .catch(() => setError(true))
  }, [])

  if (error) {
    return (
      <KnownLimit register="danger" title="Ancre de confiance illisible">
        Le démon ne répond pas sur <code>/api/trust</code>.
      </KnownLimit>
    )
  }

  if (!trust) return <Skeleton variant="rounded" height={180} />

  return (
    <Stack spacing={2.5}>
      {trust.development_keys && (
        <KnownLimit register="danger" title="Trousseau de développement compilé dans ce binaire">
          Il accepte des artefacts signés par les clés de test du dépôt — n’importe qui peut en
          forger. Normal en développement, jamais sur un équipement déployé.
        </KnownLimit>
      )}

      <SectionCard
        title="Ancre de confiance"
        icon={Fingerprint}
        accent="tertiary.main"
      >
        <Stack spacing={2}>
          <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', rowGap: 1 }}>
            {trust.required_algs.map(alg => (
              <Chip
                key={alg}
                size="small"
                label={alg}
                sx={{
                  bgcolor: 'tertiary.container',
                  color: 'tertiary.onContainer',
                  fontFamily: MONO_FONT,
                }}
              />
            ))}
          </Stack>

          <Box>
            {trust.publisher_keys.map(key => (
              <DataRow
                key={key.key_epoch}
                label={`époque ${key.key_epoch}`}
                value={key.fingerprint}
                hint="SHA-256(ed25519 ‖ ml-dsa-65), tronqué à 128 bits. Un trousseau dont seule la moitié Ed25519 serait la bonne ne produirait pas cette valeur."
                wrap
              />
            ))}
            <DataRow label="Domaine" value={trust.reseal_domain} wrap />
          </Box>
        </Stack>
      </SectionCard>
    </Stack>
  )
}
