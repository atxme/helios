// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  operatorOverview: vi.fn(),
  beginAddDeviceCeremony: vi.fn(),
  operatorCeremonyStatus: vi.fn(),
  operatorArtifacts: vi.fn(),
  advanceOperatorCeremony: vi.fn(),
  dismissOperatorCeremony: vi.fn(),
}))
vi.mock('../api', () => api)

import { AddDevicePanel } from './AddDevicePanel'

const status = (gesture: string) => ({
  session_id: 'session',
  revision: 1,
  operation: 'add_device',
  remote: 'local',
  gesture,
  allowed: [],
})

describe('AddDevicePanel', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    api.operatorOverview.mockResolvedValue({ exists: true })
    api.dismissOperatorCeremony.mockResolvedValue(undefined)
  })
  afterEach(cleanup)

  it('a_workstation_without_a_vault_offers_nothing', async () => {
    api.operatorOverview.mockResolvedValue({ exists: false })
    render(<AddDevicePanel allowed={async () => true} onDocument={vi.fn()} />)
    await waitFor(() => expect(api.operatorOverview).toHaveBeenCalled())
    expect(screen.queryByRole('button', { name: 'Ajouter ce PC' })).toBeNull()
  })

  it('the_signed_document_is_imported_once_the_ceremony_is_done', async () => {
    api.beginAddDeviceCeremony.mockResolvedValue(status('done'))
    api.operatorArtifacts.mockResolvedValue([
      { file_name: 'laptop.orion', contents: '{}', encoding: 'text' },
    ])
    const onDocument = vi.fn().mockResolvedValue(undefined)
    render(<AddDevicePanel allowed={async () => true} onDocument={onDocument} />)

    fireEvent.click(await screen.findByRole('button', { name: 'Ajouter ce PC' }))
    fireEvent.change(await screen.findByLabelText('Nom de ce PC'), { target: { value: 'laptop' } })
    fireEvent.change(screen.getByLabelText('Adresse de la gateway'), {
      target: { value: 'vpn.example:51820' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Ajouter' }))

    await waitFor(() => expect(onDocument).toHaveBeenCalledTimes(1))
    expect(api.beginAddDeviceCeremony).toHaveBeenCalledWith('laptop', 'vpn.example:51820')
    expect(onDocument.mock.calls[0]?.[0].name).toBe('laptop.orion')
  })
})
