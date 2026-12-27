#include <moonbit.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#else
#include <errno.h>
#include <sys/socket.h>
#endif

/* Interrupt both directions without unregistering the socket. IOCP still
 * needs the original HANDLE to deliver the completion of each operation. */
#ifdef _WIN32
MOONBIT_FFI_EXPORT void zhttp_interrupt_tcp(HANDLE fd) {
  shutdown((SOCKET)fd, SD_BOTH);
  CancelIoEx(fd, NULL);
}
#else
MOONBIT_FFI_EXPORT void zhttp_interrupt_tcp(int32_t fd) {
  shutdown(fd, SHUT_RDWR);
}
#endif

/* accept() can return a network error from the pending peer. A shared
 * datagram socket can also report errors for an earlier destination,
 * including ICMP port unreachable (WSAECONNRESET on Winsock). */
MOONBIT_FFI_EXPORT int zhttp_transient_socket_error(int code, int accepting) {
#ifdef _WIN32
  return code == WSAEINTR || code == WSAEWOULDBLOCK || code == WSAECONNABORTED ||
         code == WSAECONNREFUSED || code == WSAECONNRESET || code == WSAENETRESET ||
         code == WSAENETUNREACH || code == WSAEHOSTUNREACH || code == WSAETIMEDOUT ||
         code == ERROR_PORT_UNREACHABLE || code == ERROR_NETNAME_DELETED ||
         code == ERROR_CONNECTION_ABORTED || code == ERROR_HOST_UNREACHABLE ||
         code == ERROR_NETWORK_UNREACHABLE || code == WSAENOBUFS ||
         (accepting ? code == WSAEMFILE : code == WSAEMSGSIZE);
#else
  return code == EINTR || code == EWOULDBLOCK || code == EAGAIN || code == ECONNABORTED ||
         code == ECONNREFUSED || code == ECONNRESET || code == ENETRESET || code == ENETUNREACH ||
         code == EHOSTUNREACH || code == EHOSTDOWN || code == ETIMEDOUT || code == ENOBUFS ||
         (accepting ? (code == EMFILE || code == ENFILE || code == ENETDOWN ||
                       code == ENOPROTOOPT || code == EPROTO || code == EOPNOTSUPP)
                    : code == EMSGSIZE);
#endif
}
