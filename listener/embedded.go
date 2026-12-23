package listener

import "fmt"

// CheckEmbeddedPorts checks both TCP and UDP sockets for SOCKS and mixed
// listeners. It is called by the serialized SDK after the executor returns.
func CheckEmbeddedPorts(httpPort, socksPort, mixedPort int) error {
	httpMux.Lock()
	defer httpMux.Unlock()
	socksMux.Lock()
	defer socksMux.Unlock()
	mixedMux.Lock()
	defer mixedMux.Unlock()
	if httpPort != 0 && (httpListener == nil || httpListener.RawAddress() != genAddr(bindAddress, httpPort, allowLan)) {
		return fmt.Errorf("HTTP listener on port %d did not start", httpPort)
	}
	if socksPort != 0 && (socksListener == nil || socksUDPListener == nil || socksListener.RawAddress() != genAddr(bindAddress, socksPort, allowLan) || socksUDPListener.RawAddress() != genAddr(bindAddress, socksPort, allowLan)) {
		return fmt.Errorf("SOCKS listener on port %d did not start (TCP or UDP)", socksPort)
	}
	if mixedPort != 0 && (mixedListener == nil || mixedUDPLister == nil || mixedListener.RawAddress() != genAddr(bindAddress, mixedPort, allowLan) || mixedUDPLister.RawAddress() != genAddr(bindAddress, mixedPort, allowLan)) {
		return fmt.Errorf("mixed listener on port %d did not start (TCP or UDP)", mixedPort)
	}
	return nil
}
