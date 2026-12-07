// Delta converter, by Igor Pavlov. Public domain.

pub const STATE_SIZE: usize = 256;

pub fn init(state: &mut [u8; STATE_SIZE]) {
    state.fill(0);
}

pub fn encode(state: &mut [u8; STATE_SIZE], distance: usize, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    assert!((1..=STATE_SIZE).contains(&distance));

    let state = &mut state[..distance];
    let mut temp = [0u8; STATE_SIZE];
    let temp = &mut temp[..distance];
    temp.copy_from_slice(state);

    let size = data.len();
    if size <= distance {
        for (byte, previous) in data.iter_mut().zip(temp.iter_mut()) {
            let current = *byte;
            *byte = current.wrapping_sub(*previous);
            *previous = current;
        }
        let kept = distance - size;
        state[..kept].copy_from_slice(&temp[size..]);
        state[kept..].copy_from_slice(&temp[..size]);
        return;
    }

    state.copy_from_slice(&data[size - distance..]);
    let mut pos = size;
    if (size - distance) & 1 != 0 {
        pos -= 1;
        data[pos] = data[pos].wrapping_sub(data[pos - distance]);
    }
    while pos != distance {
        pos -= 1;
        data[pos] = data[pos].wrapping_sub(data[pos - distance]);
        pos -= 1;
        data[pos] = data[pos].wrapping_sub(data[pos - distance]);
    }
    while pos != 0 {
        pos -= 1;
        data[pos] = data[pos].wrapping_sub(temp[pos]);
    }
}

pub fn decode(state: &mut [u8; STATE_SIZE], distance: usize, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    assert!((1..=STATE_SIZE).contains(&distance));

    let state = &mut state[..distance];
    let size = data.len();
    if size <= distance {
        for (byte, &previous) in data.iter_mut().zip(state.iter()) {
            *byte = byte.wrapping_add(previous);
        }
        state.copy_within(size.., 0);
        state[distance - size..].copy_from_slice(data);
        return;
    }

    for (byte, &previous) in data[..distance].iter_mut().zip(state.iter()) {
        *byte = byte.wrapping_add(previous);
    }
    for pos in distance..size {
        data[pos] = data[pos].wrapping_add(data[pos - distance]);
    }
    state.copy_from_slice(&data[size - distance..]);
}
