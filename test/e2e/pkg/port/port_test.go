package port

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/sets"
)

func TestNewAllocatorPartitions(t *testing.T) {
	const from, to = 10000, 30000
	for _, mod := range []int{1, 16, 32, 64, 256} {
		t.Run(strconv.Itoa(mod), func(t *testing.T) {
			seen := sets.New[int]()
			for index := range mod {
				pa := NewAllocator(from, to, mod, index)
				require.NotEmpty(t, pa.reserved, "node %d of %d has no ports", index, mod)
				for p := range pa.reserved {
					if p < from || p > to || ((p-from)/4)%mod != index || seen.Has(p) {
						t.Fatalf("unexpected port %d for node %d of %d", p, index, mod)
					}
					seen.Insert(p)
				}
			}
			require.Len(t, seen, to-from+1)
		})
	}
}

func TestNewAllocatorInvalidBounds(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		from, to, mod, index int
	}{
		{"zero nodes", 10000, 10020, 0, 0},
		{"negative nodes", 10000, 10020, -1, 0},
		{"reversed range", 10020, 10000, 1, 0},
		{"negative index", 10000, 10020, 2, -1},
		{"index past last node", 10000, 10020, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pa *Allocator
			require.NotPanics(t, func() {
				pa = NewAllocator(tc.from, tc.to, tc.mod, tc.index)
			})
			require.NotNil(t, pa.reserved)
			require.NotNil(t, pa.used)
			require.Empty(t, pa.reserved)
			require.Empty(t, pa.used)
			require.Zero(t, pa.Get())
		})
	}
}

func TestPortAllocatorRetryPruning(t *testing.T) {
	// Allocate a listener on a random free port to simulate an occupied port
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	occupiedPort := l.Addr().(*net.TCPAddr).Port

	// Create allocator with ONLY the occupied port
	pa := NewAllocator(occupiedPort, occupiedPort, 1, 0)
	portName := GenName("test", WithRangePorts(occupiedPort, occupiedPort))

	// GetByName should attempt occupiedPort, fail, prune it, and return 0
	allocated := pa.GetByName(portName)
	require.Zero(t, allocated, "occupied port must not be allocated")

	// Ensure occupiedPort was pruned from reserved and marked used
	pa.mu.Lock()
	require.False(t, pa.reserved.Has(occupiedPort), "occupied port must be pruned from reserved")
	require.True(t, pa.used.Has(occupiedPort), "occupied port must be marked used")
	pa.mu.Unlock()

	// Now add a free port to the same allocator. Since occupiedPort was pruned,
	// the allocator must not be starved by the occupied port and must successfully allocate freePort.
	lFree, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	freePort := lFree.Addr().(*net.TCPAddr).Port
	_ = lFree.Close() // Release so it can be allocated

	pa.mu.Lock()
	pa.reserved.Insert(freePort)
	pa.mu.Unlock()

	minP := min(occupiedPort, freePort)
	maxP := max(occupiedPort, freePort)
	portName2 := GenName("test", WithRangePorts(minP, maxP))

	allocated2 := pa.GetByName(portName2)
	require.Equal(t, freePort, allocated2, "must allocate free port after occupied port was pruned")

	pa.mu.Lock()
	require.False(t, pa.reserved.Has(occupiedPort), "occupied port must remain pruned")
	require.False(t, pa.reserved.Has(freePort), "allocated port must be removed from reserved")
	require.True(t, pa.used.Has(occupiedPort), "occupied port must remain marked used")
	require.True(t, pa.used.Has(freePort), "free port must be marked used")
	pa.mu.Unlock()
}

func TestPortAllocatorRelease(t *testing.T) {
	pa := NewAllocator(15000, 15010, 1, 0)
	p := pa.Get()
	require.NotZero(t, p)

	pa.mu.Lock()
	require.True(t, pa.used.Has(p))
	require.False(t, pa.reserved.Has(p))
	pa.mu.Unlock()

	pa.Release(p)

	pa.mu.Lock()
	require.False(t, pa.used.Has(p))
	require.True(t, pa.reserved.Has(p))
	pa.mu.Unlock()
}

func TestConcurrentPortAllocation(t *testing.T) {
	const count = 10
	pa := NewAllocator(15020, 15070, 1, 0)

	var wg sync.WaitGroup
	ports := make([]int, count)
	for i := range count {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ports[idx] = pa.Get()
		}(i)
	}
	wg.Wait()

	seen := make(map[int]bool)
	for _, p := range ports {
		if p > 0 {
			require.False(t, seen[p], fmt.Sprintf("port %d allocated more than once", p))
			seen[p] = true
		}
	}
}

func TestGetConsecutive(t *testing.T) {
	pa := NewAllocator(15100, 15599, 16, 0)
	require.Nil(t, pa.GetConsecutive(-1))
	require.Nil(t, pa.GetConsecutive(0))
	require.Nil(t, pa.GetConsecutive(defaultBlockSize+1))

	allocated := sets.New[int]()
	for range 2 {
		ports := pa.GetConsecutive(3)
		require.Len(t, ports, 3)
		require.Equal(t, []int{ports[0], ports[0] + 1, ports[0] + 2}, ports)
		require.False(t, allocated.HasAny(ports...))
		require.True(t, pa.used.HasAll(ports...))
		require.False(t, pa.reserved.HasAny(ports...))
		allocated.Insert(ports...)
	}
}

func TestGetConsecutiveRelease(t *testing.T) {
	ports := NewAllocator(15600, 15649, 1, 0).GetConsecutive(3)
	require.Len(t, ports, 3)
	pa := NewAllocator(ports[0], ports[2], 1, 0)
	require.Equal(t, ports, pa.GetConsecutive(3))
	require.Nil(t, pa.GetConsecutive(1))

	pa.Release(ports[1])
	require.Equal(t, []int{ports[1]}, pa.GetConsecutive(1))
	for _, p := range ports {
		pa.Release(p)
	}
	require.Equal(t, ports, pa.GetConsecutive(3))
}

func TestAllocatorSkipsLoopbackListeners(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var busy int
			if network == "tcp" {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = l.Close() })
				busy = l.Addr().(*net.TCPAddr).Port
			} else {
				conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				busy = conn.LocalAddr().(*net.UDPAddr).Port
			}

			pa := NewAllocator(busy, busy, 1, 0)
			require.Zero(t, pa.Get())
			require.False(t, pa.reserved.Has(busy))
			require.True(t, pa.used.Has(busy))

			pa = NewAllocator(busy, busy, 1, 0)
			require.Zero(t, pa.GetByName(GenName("busy", WithRangePorts(busy-1, busy))))
			require.False(t, pa.reserved.Has(busy))
			require.True(t, pa.used.Has(busy))

			pa = NewAllocator(busy, busy+1, 1, 0)
			require.Nil(t, pa.GetConsecutive(2))
			require.False(t, pa.reserved.Has(busy))
			require.True(t, pa.used.Has(busy))
			require.True(t, pa.reserved.Has(busy+1))
		})
	}
}

func TestAllocatorSearchesPastBusyPorts(t *testing.T) {
	const busyCount = 41
	ports := NewAllocator(15700, 15899, 1, 0).GetConsecutive(busyCount + 2)
	require.Len(t, ports, busyCount+2)
	for _, p := range ports[:busyCount] {
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
	}

	t.Run("named range", func(t *testing.T) {
		// Only the first free port is inside the requested range.
		free := ports[busyCount]
		pa := NewAllocator(ports[0]-1, free+1, 1, 0)
		name := GenName("range", WithRangePorts(ports[0], free))
		require.Equal(t, free, pa.GetByName(name))
		require.Zero(t, pa.GetByName(name))
		require.True(t, pa.used.HasAll(ports[:busyCount+1]...))
		require.ElementsMatch(t, []int{ports[0] - 1, free + 1}, pa.reserved.UnsortedList())
	})

	t.Run("consecutive", func(t *testing.T) {
		pa := NewAllocator(ports[0], ports[len(ports)-1], 1, 0)
		require.Equal(t, ports[busyCount:], pa.GetConsecutive(2))
		require.Nil(t, pa.GetConsecutive(2))
		for p := range pa.reserved {
			require.False(t, pa.reserved.Has(p+1), "candidate pair starting at %d was never probed", p)
		}
	})
}

func TestPortAllocatorReleaseEdgeCases(t *testing.T) {
	pa := NewAllocator(15910, 15913, 1, 0)
	initialReserved := pa.reserved.Clone()

	// Release invalid or unallocated ports must be safe no-ops and never inject ports into reserved.
	pa.Release(0)
	pa.Release(-1)
	pa.Release(15910)
	pa.Release(15999)

	pa.mu.Lock()
	require.True(t, pa.reserved.Equal(initialReserved))
	require.Empty(t, pa.used)
	pa.mu.Unlock()

	p := pa.Get()
	require.NotZero(t, p)

	// Repeated Release calls are idempotent and do not fail if port is later re-allocated.
	pa.Release(p)
	pa.Release(p)
	pa.mu.Lock()
	require.True(t, pa.reserved.Has(p))
	require.False(t, pa.used.Has(p))
	pa.mu.Unlock()
}

func TestGetConsecutiveEdgeCases(t *testing.T) {
	t.Run("fewer reserved ports than count does not mutate state", func(t *testing.T) {
		pa := NewAllocator(16000, 16001, 1, 0)
		require.Nil(t, pa.GetConsecutive(3))
		pa.mu.Lock()
		require.Equal(t, 2, pa.reserved.Len())
		require.Empty(t, pa.used)
		pa.mu.Unlock()
	})

	t.Run("non-contiguous 4-port blocks fail for count > blockSize", func(t *testing.T) {
		pa := NewAllocator(16010, 16110, 2, 0)
		require.Nil(t, pa.GetConsecutive(defaultBlockSize+1))
	})

	t.Run("count == 1 skips UDP-busy loopback port and marks it used", func(t *testing.T) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		busy := conn.LocalAddr().(*net.UDPAddr).Port

		pa := NewAllocator(busy, busy, 1, 0)
		require.Nil(t, pa.GetConsecutive(1))
		pa.mu.Lock()
		require.False(t, pa.reserved.Has(busy))
		require.True(t, pa.used.Has(busy))
		pa.mu.Unlock()
	})

	t.Run("busy middle port evicts only busy port to used", func(t *testing.T) {
		ports := NewAllocator(16120, 16220, 1, 0).GetConsecutive(3)
		require.Len(t, ports, 3)

		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[1])))
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })

		pa := NewAllocator(ports[0], ports[2], 1, 0)
		require.Nil(t, pa.GetConsecutive(3))

		pa.mu.Lock()
		require.False(t, pa.reserved.Has(ports[1]))
		require.True(t, pa.used.Has(ports[1]))
		require.True(t, pa.reserved.Has(ports[0]))
		require.True(t, pa.reserved.Has(ports[2]))
		pa.mu.Unlock()
	})
}

func TestGetByNameInvalidFormat(t *testing.T) {
	pa := NewAllocator(16230, 16235, 1, 0)
	initialReserved := pa.reserved.Clone()

	require.Zero(t, pa.GetByName("invalid"))
	require.Zero(t, pa.GetByName("Port_test_abc_123"))

	pa.mu.Lock()
	require.True(t, pa.reserved.Equal(initialReserved))
	require.Empty(t, pa.used)
	pa.mu.Unlock()
}

func TestConcurrentGetConsecutive(t *testing.T) {
	const workers = 10
	pa := NewAllocator(16300, 16500, 1, 0)

	var wg sync.WaitGroup
	results := make([][]int, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ports := pa.GetConsecutive(2)
			if len(ports) == 2 && idx%2 == 0 {
				for _, p := range ports {
					pa.Release(p)
				}
				ports = pa.GetConsecutive(2)
			}
			results[idx] = ports
		}(i)
	}
	wg.Wait()

	seen := sets.New[int]()
	for i, run := range results {
		require.Len(t, run, 2, "worker %d failed to allocate 2 consecutive ports", i)
		require.Equal(t, run[0]+1, run[1], "worker %d ports not consecutive: %v", i, run)
		for _, p := range run {
			require.False(t, seen.Has(p), "port %d allocated more than once", p)
			seen.Insert(p)
		}
	}
}

func TestSinglePortRangeAndAllocatorLowerBound(t *testing.T) {
	t.Run("WithRangePorts equal bounds in multi-port allocator", func(t *testing.T) {
		probePorts := NewAllocator(16510, 16560, 1, 0).GetConsecutive(3)
		require.Len(t, probePorts, 3)

		target := probePorts[1]
		pa := NewAllocator(probePorts[0], probePorts[2], 1, 0)
		name := GenName("single", WithRangePorts(target, target))
		require.Equal(t, fmt.Sprintf("Port_single_%d_%d", target, target), name)

		got := pa.GetByName(name)
		require.Equal(t, target, got)
		require.Zero(t, pa.GetByName(name))
	})

	t.Run("invalid toPort name format", func(t *testing.T) {
		pa := NewAllocator(16570, 16575, 1, 0)
		require.Zero(t, pa.GetByName("Port_test_16570_bad"))
	})

	t.Run("from <= 0 never reserves or returns port 0", func(t *testing.T) {
		paEmpty := NewAllocator(0, 0, 1, 0)
		require.Empty(t, paEmpty.reserved)
		require.Zero(t, paEmpty.Get())

		paNeg := NewAllocator(-5, 0, 1, 0)
		require.Empty(t, paNeg.reserved)
		require.Zero(t, paNeg.Get())

		paLow := NewAllocator(-2, 5, 1, 0)
		require.False(t, paLow.reserved.Has(0))
		require.False(t, paLow.reserved.Has(-1))
		require.False(t, paLow.reserved.Has(-2))
		for p := range paLow.reserved {
			require.GreaterOrEqual(t, p, 1)
		}
	})

	t.Run("GetConsecutive(4) under mod > 1", func(t *testing.T) {
		pa := NewAllocator(16600, 16631, 2, 0)
		ports := pa.GetConsecutive(defaultBlockSize)
		require.Len(t, ports, defaultBlockSize)
		for i := 1; i < len(ports); i++ {
			require.Equal(t, ports[i-1]+1, ports[i])
		}
		require.Nil(t, pa.GetConsecutive(defaultBlockSize+1))
	})

	t.Run("concurrent Get, GetConsecutive(4), and Release", func(t *testing.T) {
		pa := NewAllocator(16700, 16899, 1, 0)
		const workers = 12
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				for range 5 {
					if idx%2 == 0 {
						p := pa.Get()
						if p > 0 {
							pa.Release(p)
						}
					} else {
						ps := pa.GetConsecutive(defaultBlockSize)
						for _, p := range ps {
							pa.Release(p)
						}
					}
				}
			}(i)
		}
		wg.Wait()
	})
}
