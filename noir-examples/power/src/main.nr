fn main(mut x: u64, y: pub u64) -> pub u64 {
  let mut r = 1;
  for i in 0..10 {
    r *= x;
  }
  assert(r == y);
  r
}
