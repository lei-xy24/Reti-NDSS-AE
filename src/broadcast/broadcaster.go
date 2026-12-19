package broadcast

// DeliveryHandler is invoked once per delivered broadcast instance (outside internal locks).
type DeliveryHandler func(epoch int, instanceID int, payload []byte)

// Broadcaster unifies reliable broadcast implementations (Bracha RBC and Erasure-Coded CT RBC).
type Broadcaster interface {
	Start(epoch int, instanceID int, input []byte)
	HandleMsg(signed []byte)
	QueryStatus(instanceID int) bool
	QueryReq(instanceID int) []byte
	SetDeliveryHandler(fn DeliveryHandler)
	SetEpoch(e int)
	ClearEpoch(oldEpoch int)
}
