#pragma once

// The byte-counting rule for every body the bridge streams onward
// (PROPOSAL_chunked_uploads.md §8.1).
//
// Two defects this exists to end:
//  - The cap was checked only against a DECLARED Content-Length, so a
//    `Transfer-Encoding: chunked` body — which declares none — streamed
//    without limit.
//  - A body that ended SHORT of its declared length (the client went away)
//    was taken as complete, and the core committed the truncation as the
//    file's new current version.
//
// Pure and header-only, so the rule is tested without a server.

#include <cstdint>

namespace webdav {
namespace upload_body {

enum class Verdict {
    More,       // keep reading
    Done,       // the body is complete and acceptable
    TooLarge,   // over the cap (413)
    Long,       // longer than it declared, or than the exact length required (400)
    Short,      // ended before its declared / required length (400; not an ending)
    Mismatch,   // the declared length is not the required one (400, before reading)
};

class Counter {
public:
    //: cap <= 0 = no cap. declared < 0 = no Content-Length. exact < 0 = any
    //: length (a part passes its slot's length here).
    Counter(int64_t cap, int64_t declared, int64_t exact = -1)
        : cap_(cap), declared_(declared), exact_(exact) {}

    //: Before a byte is read: a declaration already over the cap, or not the
    //: length required, is refused without reading the body at all.
    Verdict precheck() const {
        if (declared_ >= 0 && cap_ > 0 && declared_ > cap_) return Verdict::TooLarge;
        if (declared_ >= 0 && exact_ >= 0 && declared_ != exact_) return Verdict::Mismatch;
        if (exact_ >= 0 && cap_ > 0 && exact_ > cap_) return Verdict::TooLarge;
        return Verdict::More;
    }

    //: After each read of n bytes. Checked BEFORE the bytes are forwarded, so
    //: nothing over a limit ever reaches the core.
    Verdict add(int64_t n) {
        total_ += n;
        if (cap_ > 0 && total_ > cap_) return Verdict::TooLarge;
        if (declared_ >= 0 && total_ > declared_) return Verdict::Long;
        if (exact_ >= 0 && total_ > exact_) return Verdict::Long;
        return Verdict::More;
    }

    //: At end of input.
    Verdict end() const {
        if (declared_ >= 0 && total_ < declared_) return Verdict::Short;
        if (exact_ >= 0 && total_ < exact_) return Verdict::Short;
        return Verdict::Done;
    }

    int64_t total() const { return total_; }

private:
    int64_t cap_;
    int64_t declared_;
    int64_t exact_;
    int64_t total_ = 0;
};

} // namespace upload_body
} // namespace webdav
