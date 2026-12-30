// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  operatorOverview: vi.fn(),
  beginAddDeviceCeremony: vi.fn(),
  beginOpenCodeCeremony: vi.fn(),
  beginAuthorizeDeviceCeremony: vi.fn(),
  deviceCodeState: vi.fn(),
  joinWithCode: vi.fn(),
  joiningState: vi.fn(),
  leaveJoining: vi.fn(),
  operatorCeremonyStatus: vi.fn(),
  operatorArtifacts: vi.fn(),
  advanceOperatorCeremony: vi.fn(),
  dismissOperatorCeremony: vi.fn(),
}))
vi.mock('../api', () => api)

import { AddDevicePanel } from './AddDevicePanel'

const status = (operation: string, session = 'session') => ({
  session_id: session,
  revision: 1,
  operation,
  remote: 'local',
  gesture: 'done',
  allowed: [],
})

const type = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })

const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }))

describe('AddDevicePanel', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    window.localStorage.clear()
    api.operatorOverview.mockResolvedValue({ exists: true })
    api.deviceCodeState.mockResolvedValue({ state: 'closed' })
    api.joiningState.mockResolvedValue({ state: 'idle' })
    api.dismissOperatorCeremony.mockResolvedValue(undefined)
    api.leaveJoining.mockResolvedValue(undefined)
    api.joinWithCode.mockResolvedValue(undefined)
  })
  afterEach(() => {
    cleanup()
    vi.useRealTimers()
  })

  const open = async (label: string, onDocument = vi.fn().mockResolvedValue(undefined)) => {
    render(<AddDevicePanel allowed={async () => true} onDocument={onDocument} />)
    fireEvent.click(await screen.findByRole('button', { name: label }))
    await screen.findByLabelText('Adresse de la gateway')
    return onDocument
  }

  it('the_signed_document_is_imported_once_this_pc_is_added', async () => {
    api.beginAddDeviceCeremony.mockResolvedValue(status('add_device'))
    api.operatorArtifacts.mockResolvedValue([
      { file_name: 'laptop.orion', contents: '{}', encoding: 'text' },
    ])
    const onDocument = await open('Ajouter un appareil')
    type('Nom de ce PC', 'laptop')
    type('Adresse de la gateway', 'vpn.example:51820')
    click('Ajouter')

    await waitFor(() => expect(onDocument).toHaveBeenCalledTimes(1))
    expect(api.beginAddDeviceCeremony).toHaveBeenCalledWith('laptop', 'vpn.example:51820')
    expect(onDocument.mock.calls[0]?.[0].name).toBe('laptop.orion')
  })

  it('another_device_is_shown_a_code_then_authorised_by_name_and_nothing_is_imported_here', async () => {
    api.beginOpenCodeCeremony.mockResolvedValue(status('open_code', 'first'))
    api.beginAuthorizeDeviceCeremony.mockResolvedValue(status('add_device', 'second'))
    api.operatorArtifacts.mockResolvedValue([
      { file_name: 'device-code', contents: 'AB12-CD34-EF56-GH78', encoding: 'text' },
    ])
    api.deviceCodeState
      .mockResolvedValueOnce({ state: 'closed' })
      .mockResolvedValue({ state: 'asked', name: 'portable' })
    const onDocument = await open('Ajouter un appareil')
    click('Un autre appareil')
    type('Adresse de la gateway', 'vpn.example:51820')
    click('Afficher un code')

    await screen.findByText('AB12-CD34-EF56-GH78')
    await screen.findByText('« portable »')
    click('Autoriser')
    await screen.findByText('Appareil ajouté')
    expect(onDocument).not.toHaveBeenCalled()
  })

  it('a_known_gateway_is_not_typed_again_and_a_bare_ip_takes_the_default_port', async () => {
    api.beginOpenCodeCeremony.mockResolvedValue(status('open_code'))
    api.operatorArtifacts.mockResolvedValue([
      { file_name: 'device-code', contents: 'AB12-CD34-EF56-GH78', encoding: 'text' },
    ])
    render(
      <AddDevicePanel
        allowed={async () => true}
        onDocument={vi.fn()}
        knownAddress="203.0.113.7:51820"
      />,
    )
    fireEvent.click(await screen.findByRole('button', { name: 'Ajouter un appareil' }))
    const field = await screen.findByLabelText<HTMLInputElement>('Adresse de la gateway')
    expect(field.value).toBe('203.0.113.7')
    click('Un autre appareil')
    click('Afficher un code')

    await screen.findByText('AB12-CD34-EF56-GH78')
    expect(api.beginOpenCodeCeremony).toHaveBeenCalledWith('203.0.113.7:51820')
    expect(window.localStorage.getItem('helios.gateway-address')).toBe('203.0.113.7:51820')
  })

  it('a_code_used_twice_cannot_be_authorised', async () => {
    api.deviceCodeState.mockResolvedValue({ state: 'exposed' })
    render(<AddDevicePanel allowed={async () => true} onDocument={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Ajouter un appareil' }))
    await screen.findByText('Deux appareils ont utilisé ce code : il est annulé.')
    expect(screen.queryByRole('button', { name: 'Autoriser' })).toBeNull()
  })

  it('a_device_without_a_vault_joins_with_a_code_and_imports_what_it_receives', async () => {
    api.operatorOverview.mockResolvedValue({ exists: false })
    const onDocument = await open('Ajouter ce PC')
    type('Nom de ce PC', 'portable')
    type('Adresse de la gateway', 'vpn.example:51820')
    type('Code', 'ab12-cd34-ef56-gh78')
    vi.useFakeTimers()
    api.joiningState.mockResolvedValue({ state: 'ready', document: '{}' })
    await act(async () => click('Ajouter'))
    expect(api.joinWithCode).toHaveBeenCalledWith(
      'vpn.example:51820',
      'ab12-cd34-ef56-gh78',
      'portable',
    )
    await act(async () => vi.advanceTimersByTimeAsync(5000))
    expect(onDocument).toHaveBeenCalledTimes(1)
    expect(api.leaveJoining).toHaveBeenCalled()
  })
})
