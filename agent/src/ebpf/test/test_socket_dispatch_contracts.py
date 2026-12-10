import io
import os
import re


def check_dispatch_order(source, start, end, required, cleanup):
    dispatch = source.split(start, 1)[1].split(end, 1)[0]
    publish = re.search(r"\bring_sp_enqueue_(?:burst|bulk)\s*\(", dispatch)
    if publish is None:
        raise SystemExit("Missing enqueue in {}".format(start))
    for initialization in required:
        if initialization not in dispatch[:publish.start()]:
            raise SystemExit(
                "Set {} before publishing in {}".format(initialization, start)
            )
    if cleanup not in dispatch[publish.end():]:
        raise SystemExit("Missing allocation cleanup in {}".format(start))


def check_dispatch(source):
    check_dispatch_order(
        source,
        "static int register_events_handle(",
        "static inline int get_additional_memory_size(",
        (
            'clib_mem_alloc_aligned("socket_event",',
            "block_head->free_ptr = block_head;",
            "block_head->is_last = 1;",
            "block_head->fn = fn;",
        ),
        "clib_mem_free(block_head);",
    )
    check_dispatch_order(
        source,
        "static void reader_raw_cb(",
        "static void reader_lost_cb(",
        (
            'clib_mem_alloc_aligned("socket_batch",',
            "submit_data = burst_data[nr - 1];",
            "submit_data->batch_last_data = true;",
            "block_head->is_last = 1;",
        ),
        "clib_mem_free(socket_data_buff);",
    )


def check_mem_gauge(source):
    if not re.search(
        r'"clib_mem_in_use_bytes",\s*CounterType::Gauged,\s*'
        r"CounterValue::Unsigned\(ebpf_counter\.clib_mem_in_use_bytes\)",
        source,
    ):
        raise SystemExit("Report clib_mem_in_use_bytes as an unsigned gauge")


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    with io.open(os.path.join(root, "user", "socket.c"), encoding="utf-8") as source:
        check_dispatch(source.read())
    with io.open(os.path.join(root, "user", "socket.h"), encoding="utf-8") as source:
        if "clib_mem_free(block_head->free_ptr);" not in source.read():
            raise SystemExit("The consumer must release tracked socket allocations")
    with io.open(os.path.join(root, "..", "ebpf_dispatcher.rs"), encoding="utf-8") as source:
        check_mem_gauge(source.read())
    print("[OK] Socket event dispatch publication, allocation and memory gauge contracts")
