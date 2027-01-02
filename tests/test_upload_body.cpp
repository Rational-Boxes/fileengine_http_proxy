// upload_body.h — the byte-counting rule every streaming body goes through.
// PROPOSAL_chunked_uploads.md §8.1: the cap used to be enforced only when a
// Content-Length was declared, so a chunked-encoded body streamed unbounded;
// and a body that ended SHORT of its declaration was treated as complete.

#include <gtest/gtest.h>

#include "upload_body.h"

using webdav::upload_body::Counter;
using webdav::upload_body::Verdict;

TEST(UploadBody, UndeclaredBodyIsStillCapped) {
    // The §8.1 case: Transfer-Encoding: chunked, no Content-Length.
    Counter c(/*cap=*/100, /*declared=*/-1);
    EXPECT_EQ(c.add(60), Verdict::More);
    EXPECT_EQ(c.add(40), Verdict::More) << "exactly the cap is allowed";
    EXPECT_EQ(c.add(1), Verdict::TooLarge);
}

TEST(UploadBody, DeclaredOverCapIsRefusedBeforeReading) {
    Counter c(100, 101);
    EXPECT_EQ(c.precheck(), Verdict::TooLarge);
    Counter ok(100, 100);
    EXPECT_EQ(ok.precheck(), Verdict::More);
}

TEST(UploadBody, ABodyThatEndsShortIsNotComplete) {
    // A client that went away mid-body. This is the truncation that used to
    // become a file's current version.
    Counter c(1000, 500);
    EXPECT_EQ(c.add(499), Verdict::More);
    EXPECT_EQ(c.end(), Verdict::Short);
}

TEST(UploadBody, ABodyLongerThanDeclaredIsRefused) {
    Counter c(1000, 10);
    EXPECT_EQ(c.add(11), Verdict::Long);
}

TEST(UploadBody, ExactLengthForAPart) {
    // A part's length is known from the session: anything else is refused, and
    // a declared Content-Length that disagrees is refused up front.
    Counter c(1000, -1, /*exact=*/300);
    EXPECT_EQ(c.add(300), Verdict::More);
    EXPECT_EQ(c.end(), Verdict::Done);
    Counter longer(1000, -1, 300);
    EXPECT_EQ(longer.add(301), Verdict::Long);
    Counter shorter(1000, -1, 300);
    shorter.add(299);
    EXPECT_EQ(shorter.end(), Verdict::Short);
    Counter mismatched(1000, 299, 300);
    EXPECT_EQ(mismatched.precheck(), Verdict::Mismatch);
}

TEST(UploadBody, CompleteBodies) {
    Counter declared(1000, 20);
    declared.add(20);
    EXPECT_EQ(declared.end(), Verdict::Done);
    Counter undeclared(1000, -1);
    undeclared.add(5);
    EXPECT_EQ(undeclared.end(), Verdict::Done) << "an undeclared body ends when it ends";
    Counter empty(1000, 0);
    EXPECT_EQ(empty.end(), Verdict::Done);
    EXPECT_EQ(empty.total(), 0);
}

TEST(UploadBody, NoCapMeansNoCap) {
    Counter c(0, -1);
    EXPECT_EQ(c.add(1LL << 40), Verdict::More);
}
