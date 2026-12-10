import io
import os
import re


def check_dispatch_order(source, start, end, required):
    dispatch = source.split(start, 1)[1].split(end, 1)[0]
    publish = re.search(r"\bring_sp_enqueue_(?:burst|bulk)\s*\(", dispatch)
    if publish is None:
        raise SystemExit("Missing enqueue in {}".format(start))
    for initialization in required:
        if initialization not in dispatch[:publish.start()]:
            raise SystemExit(
                "Set {} before publishing in {}".format(initialization, start)
            )


def check_dispatch(source):
    check_dispatch_order(
        source,
        "static int register_events_handle(",
        "static inline int get_additional_memory_size(",
        (
            "block_head->free_ptr = block_head;",
            "block_head->is_last = 1;",
            "block_head->fn = fn;",
        ),
    )
    check_dispatch_order(
        source,
        "static void reader_raw_cb(",
        "static void reader_lost_cb(",
        (
            "submit_data = burst_data[nr - 1];",
            "submit_data->batch_last_data = true;",
            "block_head->is_last = 1;",
        ),
    )


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    with io.open(os.path.join(root, "user", "socket.c"), encoding="utf-8") as source:
        check_dispatch(source.read())
    print("[OK] Socket event dispatch publication contracts")
