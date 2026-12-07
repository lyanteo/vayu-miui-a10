#include <stdio.h>
#include <unwind.h>

extern "C" void vayu_throw_value();
static int destroyed;
struct Guard { ~Guard() { ++destroyed; } };

__attribute__((noinline)) static void cross_library_throw() {
  Guard guard;
  vayu_throw_value();
}

static _Unwind_Reason_Code frame(struct _Unwind_Context*, void* count) {
  ++*static_cast<unsigned*>(count);
  return _URC_NO_REASON;
}

int main() {
  try { vayu_throw_value(); return 5; }
  catch (int value) { if (value != 42) return 6; }
  catch (...) { return 7; }
  fputs("Direct cross-library catch passed; starting cleanup/resume test\n", stderr);
  for (int iteration = 0; iteration < 100; ++iteration) {
    try { cross_library_throw(); return 1; }
    catch (int value) { if (value != 42 || destroyed != iteration + 1) return 2; }
    catch (...) { return 3; }
  }
  unsigned frames = 0;
  _Unwind_Backtrace(frame, &frames);
  if (frames < 2) return 4;
  printf("Cross-library exception, 100 stack destructors and backtrace passed; frames=%u\n", frames);
  return 0;
}
