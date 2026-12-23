/// Values ordered by the time at which they are due.
///
/// Most authorization requests are answered long before they are due, so
/// removing a value has to be cheap and must free it at once. The heap
/// therefore only holds times and numbers, and forgets numbers without a value
/// when it comes across them or when they get too many.
struct DeadlineQueue<Value> {
    struct Identifier: Hashable, Sendable {
        fileprivate var value: UInt64
    }

    private struct Entry {
        var time: MachAbsoluteTime
        var identifier: Identifier
    }

    private var values: [Identifier: Value] = [:]
    private var heap: [Entry] = []
    private var nextIdentifier: UInt64 = 0

    /// The number of values.
    var count: Int {
        values.count
    }

    /// The number of times that are kept, with and without a value.
    var entryCount: Int {
        heap.count
    }

    /// The time of the value that is due first.
    var firstTime: MachAbsoluteTime? {
        mutating get {
            while let first = heap.first, values[first.identifier] == nil {
                removeFirstEntry()
            }
            return heap.first?.time
        }
    }

    mutating func insert(_ value: Value, at time: MachAbsoluteTime) -> Identifier {
        let identifier = Identifier(value: nextIdentifier)
        nextIdentifier += 1
        values[identifier] = value
        heap.append(Entry(time: time, identifier: identifier))
        moveUp(from: heap.count - 1)
        return identifier
    }

    mutating func remove(_ identifier: Identifier) {
        guard values.removeValue(forKey: identifier) != nil else {
            return
        }
        if heap.count > 1024, heap.count > values.count * 4 {
            heap.removeAll { values[$0.identifier] == nil }
            // An ascending array is a heap.
            heap.sort { $0.time < $1.time }
        }
    }

    /// Removes and returns the values that are due, the earliest first.
    mutating func removeDue(at now: MachAbsoluteTime) -> [Value] {
        var due: [Value] = []
        while let time = firstTime, time <= now {
            let identifier = heap[0].identifier
            removeFirstEntry()
            if let value = values.removeValue(forKey: identifier) {
                due.append(value)
            }
        }
        return due
    }

    private mutating func removeFirstEntry() {
        heap.swapAt(0, heap.count - 1)
        heap.removeLast()
        moveDown(from: 0)
    }

    private mutating func moveUp(from start: Int) {
        var index = start
        while index > 0 {
            let parent = (index - 1) / 2
            guard heap[index].time < heap[parent].time else {
                return
            }
            heap.swapAt(index, parent)
            index = parent
        }
    }

    private mutating func moveDown(from start: Int) {
        var index = start
        while true {
            var earliest = index
            for child in [2 * index + 1, 2 * index + 2] where child < heap.count {
                if heap[child].time < heap[earliest].time {
                    earliest = child
                }
            }
            guard earliest != index else {
                return
            }
            heap.swapAt(index, earliest)
            index = earliest
        }
    }
}

extension DeadlineQueue: Sendable where Value: Sendable {}
