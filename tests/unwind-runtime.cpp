#include <stdio.h>
#include <unwind.h>

extern "C" void vayu_throw_value();
static int destroyed;
struct Guard { ~Guard() { ++destroyed; } };

__attribute__((noinline)) static void cross_library_throw() {
  Guard guard;
  vayu_throw_value();
}

__attribute__((noinline)) static void nested_cleanup(int depth) {
  Guard guard;
  if (depth) nested_cleanup(depth - 1);
  else vayu_throw_value();
}

__attribute__((noinline)) static void rethrow_value() {
  Guard guard;
  try { vayu_throw_value(); }
  catch (int) { throw; }
}

static int nestedCaught;
struct NestedExceptionGuard {
  ~NestedExceptionGuard() {
    try { vayu_throw_value(); }
    catch (int value) { if (value == 42) ++nestedCaught; }
  }
};

__attribute__((noinline)) static void nested_exception() {
  NestedExceptionGuard guard;
  vayu_throw_value();
}

static _Unwind_Reason_Code frame(struct _Unwind_Context*, void* count) {
  ++*static_cast<unsigned*>(count);
  return _URC_NO_REASON;
}

extern "C" int main() {
  try { vayu_throw_value(); return 5; }
  catch (int value) { if (value != 42) return 6; }
  catch (...) { return 7; }
  fputs("Direct cross-library catch passed; starting cleanup/resume test\n", stderr);
  for (int iteration = 0; iteration < 100; ++iteration) {
    try { cross_library_throw(); return 1; }
    catch (int value) { if (value != 42 || destroyed != iteration + 1) return 2; }
    catch (...) { return 3; }
  }
  for (int depth = 0; depth <= 8; ++depth) {
    const int before = destroyed;
    try { nested_cleanup(depth); return 8; }
    catch (int value) { if (value != 42 || destroyed != before + depth + 1) return 9; }
    catch (...) { return 10; }
  }
  const int beforeRethrow = destroyed;
  try { rethrow_value(); return 11; }
  catch (int value) { if (value != 42 || destroyed != beforeRethrow + 1) return 12; }
  catch (...) { return 13; }
  try { nested_exception(); return 14; }
  catch (int value) { if (value != 42 || nestedCaught != 1) return 15; }
  catch (...) { return 16; }
  puts("Nested cleanup, nested exceptions and rethrow passed");
  unsigned frames = 0;
  _Unwind_Backtrace(frame, &frames);
  if (frames < 2) {
    fprintf(stderr, "Backtrace too short; frames=%u\n", frames);
    return 4;
  }
  printf("Cross-library exception, 100 stack destructors and backtrace passed; frames=%u\n", frames);
  return 0;
}
