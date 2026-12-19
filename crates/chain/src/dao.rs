// The DAO fork of EIP-779, which took the ether from the contracts of the DAO and
// gave it to one where its owners could get it back.

use evm::{Address, State};

/// What the first blocks of the fork say in their extra data, and how many do.
pub const DAO_EXTRA_DATA: &[u8] = b"dao-hard-fork";
pub const DAO_EXTRA_BLOCKS: u64 = 10;

/// Where the ether goes, with an address as its first 16 bytes and its last 4.
const REFUND_CONTRACT: (u128, u32) = (0xbf4ed7b27f1d666546e30d74d50d173d, 0x20bca754);

/// The accounts that lose their ether.
const ACCOUNTS: [(u128, u32); 116] = [
    (0x005f5cee7a43331d5a3d3eec71305925, 0xa62f34b6),
    (0x0101f3be8ebb4bbd39a2e3b9a3639d42, 0x59832fd9),
    (0x057b56736d32b86616a10f619859c6cd, 0x6f59092a),
    (0x06706dd3f2c9abf0a21ddcc6941d9b86, 0xf0596936),
    (0x0737a6b837f97f46ebade41b9bc3e1c5, 0x09c85c53),
    (0x07f5c1e1bc2c93e0402f23341973a0e0, 0x43f7bf8a),
    (0x0e0da70933f4c7849fc0d203f5d1d43b, 0x9ae4532d),
    (0x0ff30d6de14a8224aa97b78aea5388d1, 0xc51c1f00),
    (0x12e626b0eebfe86a56d633b9864e389b, 0x45dcb260),
    (0x1591fc0f688c81fbeb17f5426a162a70, 0x24d430c2),
    (0x17802f43a0137c506ba92291391a8a8f, 0x207f487d),
    (0x1975bd06d486162d5dc297798dfc41ed, 0xd5d160a7),
    (0x1ca6abd14d30affe533b24d7a21bff4c, 0x2d5e1f3b),
    (0x1cba23d343a983e9b5cfd19496b9a970, 0x1ada385f),
    (0x200450f06520bdd6c527622a27333338, 0x4d870efb),
    (0x21c7fdb9ed8d291d79ffd82eb2c4356e, 0xc0d81241),
    (0x23b75c2f6791eef49c69684db4c6c1f9, 0x3bf49a50),
    (0x24c4d950dfd4dd1902bbed3508144a54, 0x542bba94),
    (0x253488078a4edf4d6f42f113d1e62836, 0xa942cf1a),
    (0x27b137a85656544b1ccb5a0f2e561a57, 0x03c6a68f),
    (0x2a5ed960395e2a49b1c758cef4aa1521, 0x3cfd874c),
    (0x2b3455ec7fedf16e646268bf88846bd7, 0xa2319bb2),
    (0x2c19c7f9ae8b751e37aeb2d93a699722, 0x395ae18f),
    (0x304a554a310c7e546dfe434669c62820, 0xb7d83490),
    (0x319f70bab6845585f412ec7724b744fe, 0xc6095c85),
    (0x35a051a0010aba705c9008d7a7eff6fb, 0x88f6ea7b),
    (0x3ba4d81db016dc2890c81f3acec2454b, 0xff5aada5),
    (0x3c02a7bc0391e86d91b7d144e61c2c01, 0xa25a79c5),
    (0x40b803a9abce16f50f36a77ba41180eb, 0x90023925),
    (0x440c59b325d2997a134c2c7c60a8c616, 0x11212bad),
    (0x4486a3d68fac6967006d7a517b889fd3, 0xf98c102b),
    (0x4613f3bca5c44ea06337a9e439fbc6d4, 0x2e501d0a),
    (0x47e7aa56d6bdf3f36be34619660de612, 0x75420af8),
    (0x4863226780fe7c0356454236d3b1c879, 0x2785748d),
    (0x492ea3bb0f3315521c31f273e565b868, 0xfc090f17),
    (0x4cb31628079fb14e4bc3cd5e30c2f748, 0x9b00960c),
    (0x4deb0033bb26bc534b197e61d19e0733, 0xe5679784),
    (0x4fa802324e929786dbda3b8820dc7834, 0xe9134a2a),
    (0x4fd6ace747f06ece9c49699c7cabc62d, 0x02211f75),
    (0x51e0ddd9998364a2eb38588679f0d2c4, 0x2653e4a6),
    (0x52c5317c848ba20c7504cb2c8052abd1, 0xfde29d03),
    (0x542a9515200d14b68e934e9830d91645, 0xa980dd7a),
    (0x5524c55fb03cf21f549444ccbecb664d, 0x0acad706),
    (0x579a80d909f346fbfb1189493f521d7f, 0x48d52238),
    (0x58b95c9a9d5d26825e70a82b6adb139d, 0x3fd829eb),
    (0x5c6e67ccd5849c0d29219c4f95f1a7a9, 0x3b3f5dc5),
    (0x5c8536898fbb74fc7445814902fd0842, 0x2eac56d0),
    (0x5d2b2e6fcbe3b11d26b525e085ff818d, 0xae332479),
    (0x5dc28b15dffed94048d73806ce4b7a46, 0x12a1d48f),
    (0x5f9f3392e9f62f63b8eac0beb55541fc, 0x8627f42c),
    (0x6131c42fa982e56929107413a9d526fd, 0x99405560),
    (0x6231b6d0d5e77fe001c2a460bd9584fe, 0xe60d409b),
    (0x627a0a960c079c21c34f7612d5d230e0, 0x1b4ad4c7),
    (0x63ed5a272de2f6d968408b4acb9024f4, 0xcc208ebf),
    (0x6966ab0d485353095148a2155858910e, 0x0965b6f9),
    (0x6b0c4d41ba9ab8d8cfb5d379c69a612f, 0x2ced8ecb),
    (0x6d87578288b6cb5549d5076a207456a1, 0xf6a63dc0),
    (0x6f6704e5a10332af6672e50b3d9754dc, 0x460dfa4d),
    (0x7602b46df5390e432ef1c307d4f2c9ff, 0x6d65cc97),
    (0x779543a0491a837ca36ce8c635d6154e, 0x3c4911a6),
    (0x77ca7b50b6cd7e2f3fa008e24ab793fd, 0x56cb15f6),
    (0x782495b7b3355efb2833d56ecb34dc22, 0xad7dfcc4),
    (0x807640a13483f8ac783c557fcdf27be1, 0x1ea4ac7a),
    (0x8163e7fb499e90f8544ea62bbf80d21c, 0xd26d9efd),
    (0x84ef4b2357079cd7a7c69fd7a37cd060, 0x9a679106),
    (0x86af3e9626fce1957c82e88cbf04ddf3, 0xa2ed7915),
    (0x8d9edb3054ce5c5774a420ac37ebae0a, 0xc02343c6),
    (0x914d1b8b43e92723e64fd0a06f5bdb8d, 0xd9b10c79),
    (0x97f43a37f595ab5dd318fb46e7a155ea, 0xe057317a),
    (0x9aa008f65de0b923a2a4f02012ad034a, 0x5e2e2192),
    (0x9c15b54878ba618f494b38f0ae7443db, 0x6af648ba),
    (0x9c50426be05db97f5d64fc54bf89eff9, 0x47f0a321),
    (0x9da397b9e80755301a3b32173283a91c, 0x0ef6c87e),
    (0x9ea779f907f0b315b364b0cfc39a0fde, 0x5b02a416),
    (0x9f27daea7aca0aa0446220b98d028715, 0xe3bc803d),
    (0x9fcd2deaff372a39cc679d5c5e4de7ba, 0xfb0b1339),
    (0xa2f1ccba9395d7fcb155bba8bc92db9b, 0xafaeade7),
    (0xa3acf3a1e16b1d7c315e23510fdd7847, 0xb48234f6),
    (0xa5dc5acd6a7968a4554d89d65e59b7fd, 0x3bff0f90),
    (0xa82f360a8d3455c5c41366975bde739c, 0x37bfeb8a),
    (0xac1ecab32727358dba8962a0f3b26173, 0x1aad9723),
    (0xaccc230e8a6e5be9160b8cdf2864dd2a, 0x001c28b6),
    (0xacd87e28b0c9d1254e868b81cba4cc20, 0xd9a32225),
    (0xadf80daec7ba8dcf15392f1ac611fff6, 0x5d94f880),
    (0xaeeb8ff27288bdabc0fa5ebb731b6f40, 0x9507516c),
    (0xb136707642a4ea12fb4bae820f03d256, 0x2ebff487),
    (0xb2c6f0dfbb716ac562e2d85d6cb2f8d5, 0xee87603e),
    (0xb3fb0e5aba0e20e5c49d252dfd30e102, 0xb171a425),
    (0xb52042c8ca3f8aa246fa79c3feaa3d95, 0x9347c0ab),
    (0xb9637156d330c0d605a791f1c31ba589, 0x0582fe1c),
    (0xbb9bc244d798123fde783fcc1c72d3bb, 0x8c189413),
    (0xbc07118b9ac290e4622f5e77a0853539, 0x789effbe),
    (0xbcf899e6c7d9d5a215ab1e3444c86806, 0xfa854c76),
    (0xbe8539bfe837b67d1282b2b1d61c3f72, 0x3966f049),
    (0xc4bbd073882dd2add2424cf47d352134, 0x05b01324),
    (0xca544e5c4687d109611d0f8f928b53a2, 0x5af72448),
    (0xcbb9d3703e651b0d496cdefb8b92c25a, 0xeb2171f7),
    (0xcc34673c6c40e791051898567a1222da, 0xf90be287),
    (0xceaeb481747ca6c540a000c1f3641f8c, 0xef161fa7),
    (0xd131637d5275fd1a68a3200f4ad25c71, 0xa2a9522e),
    (0xd164b088bd9108b60d0ca3751da4bceb, 0x207b0782),
    (0xd1ac8b1ef1b69ff51d1d401a476e7e61, 0x2414f091),
    (0xd343b217de44030afaa275f54d31a931, 0x7c7f441e),
    (0xd4fe7bc31cedb7bfb8a345f31e668033, 0x056b2728),
    (0xd9aef3a1e38a39c16b31d1ace71bca8e, 0xf58d315b),
    (0xda2fef9e4a3230988ff17df2165440f3, 0x7e8b1708),
    (0xdbe9b615a3ae8709af8b93336ce9b477, 0xe4ac0940),
    (0xe308bd1ac5fda103967359b2712dd89d, 0xeffb7973),
    (0xe4ae1efdfc53b73893af49113d8694a0, 0x57b9c0d1),
    (0xec8e57756626fdc07c63ad2eafbd28d0, 0x8e7b0ca5),
    (0xecd135fa4f61a655311e86238c92adcd, 0x779555d2),
    (0xf0b1aa0eb660754448a7937c022e30aa, 0x692fe0c5),
    (0xf1385fb24aad0cd7432824085e42aff9, 0x0886fef5),
    (0xf14c14075d6c4ed84b86798af0956dee, 0xf67365b5),
    (0xf4c64518ea10f995918a454158c6b614, 0x07ea345c),
    (0xfe24cdd8648121a43a7c86d289be4dd2, 0x951ed49f),
];

fn to_address(parts: &(u128, u32)) -> Address {
    let mut out = [0u8; 20];
    out[..16].copy_from_slice(&parts.0.to_be_bytes());
    out[16..].copy_from_slice(&parts.1.to_be_bytes());
    out
}

pub fn take_from_dao(state: &mut State) {
    let refund = to_address(&REFUND_CONTRACT);
    for parts in &ACCOUNTS {
        let account = to_address(parts);
        let balance = state.balance(&account);
        state.transfer(&account, &refund, &balance);
    }
}
