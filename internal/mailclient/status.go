package mailclient

type WorkerStatus struct {
	AccountCount   int
	Running        bool
	SendFailed     bool
	PollFailed     bool
	PrivateEnabled bool
}
