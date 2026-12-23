import { AxiosError } from 'axios'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { handleServerError } from './handle-server-error'

const toastError = vi.hoisted(() => vi.fn())

vi.mock('sonner', () => ({
  toast: {
    error: toastError,
  },
}))

beforeEach(() => {
  vi.mocked(toastError).mockClear()
  window.localStorage.setItem('lizen-locale', 'en')
})

describe('handleServerError', () => {
  it('shows a localized generic message for unknown errors', () => {
    handleServerError(new Error('network'))

    expect(toastError).toHaveBeenCalledWith('network')
  })

  it('maps Lizen API error codes to localized messages', () => {
    const error = new AxiosError('Unauthorized')
    error.response = {
      status: 401,
      data: {
        error: {
          code: 'INVALID_TWO_FACTOR_CODE',
          message: 'bad totp',
        },
      },
    } as AxiosError['response']

    handleServerError(error)

    expect(toastError).toHaveBeenCalledWith('Invalid authenticator code')
  })

  it('falls back to server message when error code is unmapped', () => {
    const error = new AxiosError('Bad request')
    error.response = {
      status: 400,
      data: {
        error: {
          code: 'CUSTOM_CODE',
          message: 'Custom backend detail',
        },
      },
    } as AxiosError['response']

    handleServerError(error)

    expect(toastError).toHaveBeenCalledWith('Custom backend detail')
  })
})
