// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { FileField } from './FileField'

afterEach(cleanup)

describe('FileField', () => {
  it('shows the chosen file name and hands the file over', () => {
    const onFile = vi.fn()
    render(<FileField label="Séquestre (wg-key.escrow)" onFile={onFile} />)

    expect(screen.getByRole('button', { name: 'Parcourir : Séquestre (wg-key.escrow)' }).textContent).toBe('Parcourir…')
    expect(screen.getByPlaceholderText('Aucun fichier sélectionné')).toBeTruthy()

    const file = new File(['x'], 'wg-key.escrow')
    fireEvent.change(screen.getByLabelText('Séquestre (wg-key.escrow)'), { target: { files: [file] } })

    expect(onFile).toHaveBeenCalledWith(file)
    expect(screen.getByDisplayValue('wg-key.escrow')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Parcourir : Séquestre (wg-key.escrow)' }).textContent).toBe('Changer…')
  })

  it('opens the native picker from the button', () => {
    render(<FileField label="Fichier de demande" onFile={() => {}} />)
    const input = screen.getByLabelText('Fichier de demande') as HTMLInputElement
    const click = vi.spyOn(input, 'click')

    fireEvent.click(screen.getByRole('button', { name: 'Parcourir : Fichier de demande' }))

    expect(click).toHaveBeenCalledTimes(1)
  })
})
