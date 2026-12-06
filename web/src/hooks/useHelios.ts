import { useCallback, useEffect, useRef, useState } from 'react'
import {
  createWebSocket,
  fetchStatus,
  releaseCaptivePortal,
  setSplitTunnel,
  tunnelStart,
  tunnelStop,
} from '../api'
import type { DisplayEvent, HeliosEvent, Status, TelemetrySample, TunnelState } from '../types'
import { FACTS_REFRESH_MS } from './useGatewayFacts'

const MAX_EVENTS = 100
// One hour of samples at the gateway's one-per-second telemetry rate.
export const MAX_TELEMETRY = 3600

export type WsStatus = 'connecting' | 'connected' | 'disconnected'

export function useHelios() {
  const [status, setStatus] = useState<Status | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [events, setEvents] = useState<Array<DisplayEvent & { ts: string }>>([])
  const [telemetry, setTelemetry] = useState<TelemetrySample[]>([])
  const [wsStatus, setWsStatus] = useState<WsStatus>('connecting')
  const [tunnelUpSince, setTunnelUpSince] = useState<Date | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const backoffRef = useRef(1000)
  // Set on unmount so that a socket closing afterwards cannot schedule a
  // reconnection behind the hook's back.
  const stoppedRef = useRef(false)
  // Telemetry arrives faster than the screen needs: samples are buffered and
  // merged into the state at most once per animation frame.
  const telemetryBufferRef = useRef<TelemetrySample[]>([])
  const telemetryFrameRef = useRef<number | null>(null)

  const flushTelemetry = useCallback(() => {
    telemetryFrameRef.current = null
    const batch = telemetryBufferRef.current
    if (batch.length === 0) return
    telemetryBufferRef.current = []
    setTelemetry(previous => [...previous, ...batch].slice(-MAX_TELEMETRY))
  }, [])

  const scheduleTelemetryFlush = useCallback(() => {
    // Hidden tabs get no animation frames: samples wait for visibilitychange.
    if (telemetryFrameRef.current !== null) return
    if (document.visibilityState === 'hidden') return
    telemetryFrameRef.current = requestAnimationFrame(flushTelemetry)
  }, [flushTelemetry])

  const pushTelemetry = useCallback((sample: TelemetrySample) => {
    const buffer = telemetryBufferRef.current
    buffer.push(sample)
    if (buffer.length > MAX_TELEMETRY) buffer.splice(0, buffer.length - MAX_TELEMETRY)
    scheduleTelemetryFlush()
  }, [scheduleTelemetryFlush])

  useEffect(() => {
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible' && telemetryBufferRef.current.length > 0) {
        scheduleTelemetryFlush()
      }
    }
    document.addEventListener('visibilitychange', onVisibilityChange)
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange)
      if (telemetryFrameRef.current !== null) {
        cancelAnimationFrame(telemetryFrameRef.current)
        telemetryFrameRef.current = null
      }
      telemetryBufferRef.current = []
    }
  }, [scheduleTelemetryFlush])

  const pushEvent = useCallback((event: DisplayEvent) => {
    const ts = new Date().toLocaleTimeString('fr-FR', {
      hour12: false,
      timeZone: 'Europe/Paris',
    })
    setEvents(previous => [{ ...event, ts }, ...previous].slice(0, MAX_EVENTS))
  }, [])

  const refresh = useCallback(async () => {
    const next = await fetchStatus()
    setStatus(next)
    setError(null)
    // The gateway's clock is authoritative: a browser stamp counts only from
    // this console's first look, so every reload would restart the uptime.
    if (next.state !== 'up') setTunnelUpSince(null)
    else if (typeof next.state_since_seconds === 'number') {
      setTunnelUpSince(new Date(Date.now() - next.state_since_seconds * 1000))
    }
    return next
  }, [])

  const connectWebSocket = useCallback(() => {
    if (stoppedRef.current) return
    const readyState = wsRef.current?.readyState
    if (readyState === WebSocket.OPEN || readyState === WebSocket.CONNECTING) return
    if (reconnectRef.current) {
      clearTimeout(reconnectRef.current)
      reconnectRef.current = null
    }
    setWsStatus('connecting')

    const ws = createWebSocket()
    wsRef.current = ws
    // Events from a socket that is no longer the current one (replaced, or
    // closed on unmount) must not touch state nor schedule a reconnection.
    const isCurrent = () => !stoppedRef.current && wsRef.current === ws

    ws.onopen = () => {
      if (!isCurrent()) return
      setWsStatus('connected')
      backoffRef.current = 1000
    }

    ws.onmessage = (message: MessageEvent) => {
      if (!isCurrent()) return
      const event: HeliosEvent = JSON.parse(message.data as string)
      if (event.type === 'state_changed') {
        setStatus(current => current ? { ...current, state: event.state } : current)
        if (event.state === 'up') setTunnelUpSince(current => current ?? new Date())
        else setTunnelUpSince(null)
      } else if (event.type === 'telemetry') {
        pushTelemetry({
          rx_bps: event.rx_bps,
          tx_bps: event.tx_bps,
          rx_pps: event.rx_pps,
          tx_pps: event.tx_pps,
        })
        return
      } else if (event.type === 'split_tunnel_changed') {
        setStatus(current => current ? { ...current, split_tunnel_cidrs: event.cidrs } : current)
      } else if (event.type === 'mtu_discovered') {
        // The WAN and its transport MTU come from the status read; the event
        // only moves the tunnel figures, so those are patched and the rest kept.
        setStatus(current => current ? {
          ...current,
          mss_clamp: event.mss,
          mtu: current.mtu ? { ...current.mtu, tunnel_mtu: event.mtu, mss: event.mss } : current.mtu,
        } : current)
      } else if (event.type === 'captive_portal_detected') {
        setStatus(current => current ? { ...current, captive_portal_gateway: event.gateway } : current)
      }
      pushEvent(event)
    }

    ws.onclose = () => {
      if (!isCurrent()) return
      wsRef.current = null
      setWsStatus('disconnected')
      const delay = Math.min(backoffRef.current, 30_000)
      backoffRef.current = delay * 2
      reconnectRef.current = setTimeout(() => {
        reconnectRef.current = null
        connectWebSocket()
      }, delay)
    }
    ws.onerror = () => ws.close()
  }, [pushEvent, pushTelemetry])

  useEffect(() => {
    refresh().catch(() => setError('Impossible de joindre heliosd sur son adresse d’administration'))
    stoppedRef.current = false
    connectWebSocket()
    return () => {
      stoppedRef.current = true
      if (reconnectRef.current) {
        clearTimeout(reconnectRef.current)
        reconnectRef.current = null
      }
      // Closing a socket still in CONNECTING aborts the handshake; its close
      // event is then ignored by the guard above.
      wsRef.current?.close()
      wsRef.current = null
    }
  }, [connectWebSocket, refresh])

  // The status carries the PSK ages and the handshake ages: re-read them on the
  // facts cadence while the page is visible, so they do not freeze. Same
  // schedule as `useGatewayFacts`; the mount read above is the first one.
  useEffect(() => {
    let timer: ReturnType<typeof setInterval> | undefined
    const isVisible = () => document.visibilityState === 'visible'
    const poll = () => {
      refresh().catch(() => setError('Impossible de joindre heliosd sur son adresse d’administration'))
    }
    const stop = () => {
      if (timer !== undefined) clearInterval(timer)
      timer = undefined
    }
    const start = () => {
      stop()
      timer = setInterval(() => {
        if (isVisible()) poll()
      }, FACTS_REFRESH_MS)
    }
    const onVisibilityChange = () => {
      if (isVisible()) {
        poll()
        start()
      } else {
        stop()
      }
    }

    if (isVisible()) start()
    document.addEventListener('visibilitychange', onVisibilityChange)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }, [refresh])

  const run = async (action: () => Promise<void>) => {
    setError(null)
    try {
      await action()
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
      throw cause
    }
  }

  const currentState: TunnelState = status?.state ?? 'down'

  return {
    status,
    error,
    events,
    telemetry,
    wsStatus,
    currentState,
    tunnelUpSince,
    refresh,
    connect: () => run(tunnelStart),
    disconnect: () => run(tunnelStop),
    releaseCaptivePortal: () => run(releaseCaptivePortal),
    updateSplitTunnel: (cidrs: string[]) => run(() => setSplitTunnel(cidrs)),
  }
}
