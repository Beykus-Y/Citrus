package queue

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Pop and Last used to look at the length before taking the lock: of two
// goroutines that saw the last item, the second one indexed an empty slice.
func TestQueueConcurrentPopOfTheLastItem(t *testing.T) {
	for i := 0; i < 2000; i++ {
		q := New[int](1)
		q.Put(1)
		var wg sync.WaitGroup
		start := make(chan struct{})
		got := make(chan int, 4)
		for j := 0; j < cap(got); j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_ = q.Last()
				got <- q.Pop()
			}()
		}
		close(start)
		wg.Wait()
		close(got)
		sum := 0
		for v := range got {
			sum += v
		}
		assert.Equal(t, 1, sum, "the item is handed out once")
		assert.Zero(t, q.Len())
	}
}
