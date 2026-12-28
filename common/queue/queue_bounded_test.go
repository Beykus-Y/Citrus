package queue

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestQueuePutBounded(t *testing.T) {
	q := New[int](0)
	for i := 1; i <= 5; i++ {
		q.PutBounded(i, 3)
	}
	assert.Equal(t, []int{3, 4, 5}, q.Copy(), "the newest items stay, in order")
	assert.Equal(t, 5, q.Last())

	q.Put(6, 7)
	q.PutBounded(8, 2)
	assert.Equal(t, []int{7, 8}, q.Copy(), "a queue already over the limit is cut to it")

	for _, limit := range []int{0, -1} {
		q.PutBounded(9, limit)
		assert.Zero(t, q.Len())
		assert.Zero(t, q.Last())
		assert.Zero(t, q.Pop())
	}
}

// No reader sees more items than the limit, however many writers there are.
func TestQueuePutBoundedConcurrent(t *testing.T) {
	const limit = 10
	q := New[int](limit)
	var writers, readers sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if n := len(q.Copy()); n > limit {
					t.Errorf("%d items are kept", n)
					return
				}
				_ = q.Last()
			}
		}()
	}
	for i := 0; i < 8; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for j := 1; j <= 1000; j++ {
				q.PutBounded(j, limit)
			}
		}()
	}
	writers.Wait()
	close(stop)
	readers.Wait()
	assert.EqualValues(t, limit, q.Len())
}
