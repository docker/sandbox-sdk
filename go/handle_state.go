package sandbox

import "sync/atomic"

// handleState is the state a live handle last read, safe for concurrent use; its zero value holds none.
//
// A state is stored with a ticket and replaces the one stored unless that one has a newer ticket. A read takes its ticket when it
// starts and a mutation's answer when it arrives, so the answer replaces what earlier reads stored and a read that started before
// it arrived cannot overwrite it; when two calls overlap, the handle holds the state of one of them, and Refresh settles it.
type handleState[T any] struct {
	tickets atomic.Uint64
	stored  atomic.Pointer[ticketedState[T]]
}

type ticketedState[T any] struct {
	info   T
	ticket uint64
}

// init stores the state a handle is made with, which every later store replaces.
func (h *handleState[T]) init(info T) { h.stored.Store(&ticketedState[T]{info: info}) }

// load is the state stored, and whether there is one.
func (h *handleState[T]) load() (T, bool) {
	if stored := h.stored.Load(); stored != nil {
		return stored.info, true
	}
	var zero T
	return zero, false
}

// current is the state stored, or the zero state.
func (h *handleState[T]) current() T {
	info, _ := h.load()
	return info
}

// ticket takes the next ticket.
func (h *handleState[T]) ticket() uint64 { return h.tickets.Add(1) }

// store stores info by the ticket rule.
func (h *handleState[T]) store(ticket uint64, info T) {
	h.storeFrom(ticket, func(T) T { return info })
}

// storeAnswer stores a mutation's answer with a ticket taken now, as it arrives.
func (h *handleState[T]) storeAnswer(info T) { h.store(h.ticket(), info) }

// storeFrom stores next of the state it replaces, by the ticket rule; next runs again whenever another call stored first,
// so what it takes from the replaced state is the state it replaces.
func (h *handleState[T]) storeFrom(ticket uint64, next func(replaced T) T) {
	for {
		stored := h.stored.Load()
		if stored != nil && stored.ticket >= ticket {
			return
		}
		var replaced T
		if stored != nil {
			replaced = stored.info
		}
		if h.stored.CompareAndSwap(stored, &ticketedState[T]{info: next(replaced), ticket: ticket}) {
			return
		}
	}
}
