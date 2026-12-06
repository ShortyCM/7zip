#include <stdlib.h>

#include "LzmaDec.h"
#include "LzmaEnc.h"

static void *FixtureAlloc(ISzAllocPtr allocator, size_t size)
{
  (void)allocator;
  return malloc(size);
}

static void FixtureFree(ISzAllocPtr allocator, void *address)
{
  (void)allocator;
  free(address);
}

int BenchEncodeFixture(Byte *dest, SizeT *destLen, const Byte *src, SizeT srcLen,
    Byte properties[LZMA_PROPS_SIZE])
{
  static const ISzAlloc allocator = { FixtureAlloc, FixtureFree };
  SizeT propertiesLen = LZMA_PROPS_SIZE;
  CLzmaEncProps props;
  LzmaEncProps_Init(&props);
  props.level = 5;
  props.dictSize = 1 << 20;
  props.numThreads = 1;
  return LzmaEncode(dest, destLen, src, srcLen, &props, properties, &propertiesLen,
      0, NULL, &allocator, &allocator);
}

/* Use the upstream context layout, including the assembly's probability offset. */
typedef struct
{
  SizeT inputPos, outputPos;
  UInt32 range, code, processed, reps[4], state, remaining;
} BenchDecodeState;

int Z7_FASTCALL LzmaDec_DecodeReal_3(CLzmaDec *p, SizeT limit, const Byte *bufLimit);

int BenchDecode(Byte *output, SizeT outputLen, CLzmaProb *probs, UInt32 numProbs,
    const Byte *input, SizeT inputLimit, const Byte properties[LZMA_PROPS_SIZE],
    BenchDecodeState *state)
{
  CLzmaDec p = { 0 };
  unsigned i;
  const unsigned lcLpPb = properties[0];
  p.prop.lc = (Byte)(lcLpPb % 9);
  p.prop.lp = (Byte)((lcLpPb / 9) % 5);
  p.prop.pb = (Byte)(lcLpPb / 45);
  p.prop.dicSize = (UInt32)properties[1] | ((UInt32)properties[2] << 8) |
      ((UInt32)properties[3] << 16) | ((UInt32)properties[4] << 24);
  p.probs = probs;
  p.probs_1664 = probs + 1664;
  p.numProbs = numProbs;
  p.dic = output;
  p.dicBufSize = outputLen;
  p.dicPos = state->outputPos;
  p.buf = input + state->inputPos;
  p.range = state->range;
  p.code = state->code;
  p.processedPos = state->processed;
  for (i = 0; i < 4; i++)
    p.reps[i] = state->reps[i];
  p.state = state->state;
  p.remainLen = state->remaining;
  {
    const int result = LzmaDec_DecodeReal_3(&p, outputLen, input + inputLimit);
    state->inputPos = (SizeT)(p.buf - input);
    state->outputPos = p.dicPos;
    state->range = p.range;
    state->code = p.code;
    state->processed = p.processedPos;
    for (i = 0; i < 4; i++)
      state->reps[i] = p.reps[i];
    state->state = p.state;
    state->remaining = p.remainLen;
    return result;
  }
}
