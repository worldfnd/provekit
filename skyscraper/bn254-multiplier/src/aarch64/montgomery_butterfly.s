// GENERATED FILE, DO NOT EDIT!
// in("x0") even[0], in("x1") even[1], in("x2") even[2], in("x3") even[3],
// in("x4") odd[0], in("x5") odd[1], in("x6") odd[2], in("x7") odd[3],
// in("x8") omega[0], in("x9") omega[1], in("x10") omega[2], in("x11") omega[3],
// in("x12") table,
// lateout("x12") out[0], lateout("x13") out[1], lateout("x14") out[2], lateout("x15") out[3], lateout("x4") out[4], lateout("x5") out[5], lateout("x6") out[6], lateout("x7") out[7],
// lateout("x0") _, lateout("x1") _, lateout("x2") _, lateout("x3") _, lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x16") _, lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _, lateout("x23") _, lateout("x24") _, lateout("x25") _, lateout("x26") _
  mul x13, x4, x8
  umulh x14, x4, x8
  mul x15, x5, x8
  umulh x16, x5, x8
  mul x17, x6, x8
  umulh x20, x6, x8
  mul x21, x7, x8
  umulh x8, x7, x8
  adds x14, x15, x14
  adcs x15, x17, x16
  adcs x16, x21, x20
  cinc x8, x8, hs
  mul x17, x4, x9
  umulh x20, x4, x9
  mul x21, x5, x9
  umulh x22, x5, x9
  mul x23, x6, x9
  umulh x24, x6, x9
  mul x25, x7, x9
  umulh x9, x7, x9
  adds x20, x21, x20
  adcs x21, x23, x22
  adcs x22, x25, x24
  cinc x9, x9, hs
  adds x14, x14, x17
  adcs x15, x15, x20
  adcs x16, x16, x21
  adcs x8, x8, x22
  cinc x9, x9, hs
  mul x17, x4, x10
  umulh x20, x4, x10
  mul x21, x5, x10
  umulh x22, x5, x10
  mul x23, x6, x10
  umulh x24, x6, x10
  mul x25, x7, x10
  umulh x10, x7, x10
  adds x20, x21, x20
  adcs x21, x23, x22
  adcs x22, x25, x24
  cinc x10, x10, hs
  mul x23, x4, x11
  umulh x4, x4, x11
  mul x24, x5, x11
  umulh x5, x5, x11
  mul x25, x6, x11
  umulh x6, x6, x11
  mul x26, x7, x11
  umulh x7, x7, x11
  adds x4, x24, x4
  adcs x5, x25, x5
  adcs x6, x26, x6
  cinc x7, x7, hs
  adds x11, x20, x23
  adcs x4, x21, x4
  adcs x5, x22, x5
  adcs x6, x10, x6
  cinc x7, x7, hs
  mov x10, #0
  adds x15, x15, x17
  adcs x11, x16, x11
  adcs x4, x8, x4
  adcs x5, x9, x5
  adcs x6, x6, x10
  adc x7, x7, x10
  ldp x8, x9, [x12, #0]
  mul x10, x13, x8
  umulh x8, x13, x8
  mul x16, x13, x9
  umulh x9, x13, x9
  ldp x17, x20, [x12, #16]
  mul x21, x13, x17
  umulh x17, x13, x17
  mul x22, x13, x20
  umulh x13, x13, x20
  adds x8, x16, x8
  adcs x9, x21, x9
  adcs x16, x22, x17
  cinc x13, x13, hs
  adds x10, x11, x10
  adcs x4, x4, x8
  adcs x5, x5, x9
  adcs x6, x6, x16
  adc x7, x7, x13
  ldp x8, x9, [x12, #32]
  mul x11, x14, x8
  umulh x8, x14, x8
  mul x13, x14, x9
  umulh x9, x14, x9
  ldp x16, x17, [x12, #48]
  mul x20, x14, x16
  umulh x16, x14, x16
  mul x21, x14, x17
  umulh x14, x14, x17
  adds x8, x13, x8
  adcs x9, x20, x9
  adcs x13, x21, x16
  cinc x14, x14, hs
  ldp x16, x17, [x12, #64]
  mul x20, x15, x16
  umulh x16, x15, x16
  mul x21, x15, x17
  umulh x17, x15, x17
  ldp x22, x23, [x12, #80]
  mul x24, x15, x22
  umulh x22, x15, x22
  mul x25, x15, x23
  umulh x15, x15, x23
  adds x16, x21, x16
  adcs x17, x24, x17
  adcs x21, x25, x22
  cinc x15, x15, hs
  adds x11, x11, x20
  adcs x8, x8, x16
  adcs x9, x9, x17
  adcs x13, x13, x21
  adc x14, x14, x15
  adds x10, x10, x11
  adcs x4, x4, x8
  adcs x5, x5, x9
  adcs x6, x6, x13
  adc x7, x7, x14
  ldr x8, [x12, #160]
  mul x8, x8, x10
  ldp x9, x11, [x12, #96]
  ldp x13, x14, [x12, #112]
  umulh x9, x8, x9
  mul x15, x8, x11
  umulh x11, x8, x11
  mul x16, x8, x13
  umulh x13, x8, x13
  mul x17, x8, x14
  umulh x8, x8, x14
  cmp x10, #1
  adcs x4, x4, x15
  adcs x5, x5, x16
  adcs x6, x6, x17
  cinc x7, x7, hs
  adds x4, x4, x9
  adcs x5, x5, x11
  adcs x6, x6, x13
  adc x7, x7, x8
  ldp x8, x9, [x12, #128]
  ldp x10, x11, [x12, #144]
  subs x12, x4, x8
  sbcs x13, x5, x9
  sbcs x14, x6, x10
  sbcs x15, x7, x11
  csel x4, x12, x4, hs
  csel x5, x13, x5, hs
  csel x6, x14, x6, hs
  csel x7, x15, x7, hs
  adds x12, x0, x4
  adcs x13, x1, x5
  adcs x14, x2, x6
  adc x15, x3, x7
  subs x16, x12, x8
  sbcs x17, x13, x9
  sbcs x20, x14, x10
  sbcs x21, x15, x11
  csel x12, x16, x12, hs
  csel x13, x17, x13, hs
  csel x14, x20, x14, hs
  csel x15, x21, x15, hs
  subs x4, x0, x4
  sbcs x5, x1, x5
  sbcs x6, x2, x6
  sbcs x7, x3, x7
  csetm x16, lo
  and x8, x8, x16
  and x9, x9, x16
  and x10, x10, x16
  and x11, x11, x16
  adds x4, x4, x8
  adcs x5, x5, x9
  adcs x6, x6, x10
  adc x7, x7, x11
