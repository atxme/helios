import { useId, useRef, useState, type ReactNode } from 'react'
import Button from '@mui/material/Button'
import FormControl from '@mui/material/FormControl'
import FormHelperText from '@mui/material/FormHelperText'
import InputAdornment from '@mui/material/InputAdornment'
import InputLabel from '@mui/material/InputLabel'
import OutlinedInput from '@mui/material/OutlinedInput'
import type { SxProps, Theme } from '@mui/material/styles'
import { FileUp } from 'lucide-react'

import { InfoHint } from './InfoHint'

interface FileFieldProps {
  label: string
  accept?: string
  helperText?: ReactNode
  /** An explanation behind an ⓘ in the field, for what helperText would only repeat. */
  hint?: string
  onFile: (file: File | null) => void
  sx?: SxProps<Theme>
}

/**
 * A file picker drawn like the outlined text fields beside it: floating label,
 * the chosen file's name, and a "Parcourir…" button. The browser's own control
 * stays in the page, hidden, and carries the label, so it is still the element
 * a label query or a screen reader reaches.
 */
export function FileField({ label, accept, helperText, hint, onFile, sx }: FileFieldProps) {
  const id = useId()
  const input = useRef<HTMLInputElement>(null)
  const [fileName, setFileName] = useState<string | null>(null)

  const browse = () => input.current?.click()

  return (
    <FormControl size="small" variant="outlined" fullWidth sx={sx}>
      <InputLabel htmlFor={id} shrink>
        {label}
      </InputLabel>
      <OutlinedInput
        notched
        label={label}
        value={fileName ?? ''}
        placeholder="Aucun fichier sélectionné"
        readOnly
        onClick={browse}
        inputProps={{ tabIndex: -1, 'aria-hidden': true }}
        endAdornment={
          <InputAdornment position="end">
            {hint && <InfoHint text={hint} sx={{ mr: 0.5 }} />}
            <Button
              size="small"
              variant="text"
              color="inherit"
              startIcon={<FileUp size={14} aria-hidden />}
              aria-label={`Parcourir : ${label}`}
              onClick={(event) => {
                event.stopPropagation()
                browse()
              }}
              sx={{ mr: -0.75, minHeight: 26, fontSize: 11.5, textTransform: 'none' }}
            >
              {fileName ? 'Changer…' : 'Parcourir…'}
            </Button>
          </InputAdornment>
        }
        sx={{ cursor: 'pointer', '& input': { cursor: 'pointer', textOverflow: 'ellipsis' } }}
      />
      <input
        ref={input}
        id={id}
        type="file"
        hidden
        accept={accept}
        onChange={(event) => {
          const file = event.target.files?.[0] ?? null
          setFileName(file?.name ?? null)
          onFile(file)
        }}
      />
      {helperText && <FormHelperText>{helperText}</FormHelperText>}
    </FormControl>
  )
}
