using System.Security.Cryptography;
using System.Text;

namespace IT.Identity.Tests;

public sealed class Base32Tests
{
    // RFC 4648 section 10, lowercased with padding removed.
    [Theory]
    [InlineData("", "")]
    [InlineData("f", "my")]
    [InlineData("fo", "mzxq")]
    [InlineData("foo", "mzxw6")]
    [InlineData("foob", "mzxw6yq")]
    [InlineData("fooba", "mzxw6ytb")]
    [InlineData("foobar", "mzxw6ytboi")]
    public void Matches_RFC_4648(string data, string encoded)
    {
        var bytes = Encoding.ASCII.GetBytes(data);
        Assert.Equal(encoded, Base32.Encode(bytes));
        var decoded = new byte[bytes.Length];
        Assert.True(Base32.TryDecode(encoded, decoded));
        Assert.Equal(bytes, decoded);
    }

    [Theory]
    [InlineData("mz", 1)] // nonzero trailing bit
    [InlineData("MY", 1)]
    [InlineData("my=", 1)]
    [InlineData("m", 1)]
    [InlineData("myy", 1)]
    [InlineData("m1", 1)]
    [InlineData("mzxq", 1)]
    [InlineData("mzxr", 2)] // nonzero trailing bits
    public void Rejects_noncanonical_input(string encoded, int length) => Assert.False(Base32.TryDecode(encoded, new byte[length]));

    [Fact]
    public void Round_trips_every_length()
    {
        for (var length = 0; length <= 70; length++)
        {
            var bytes = RandomNumberGenerator.GetBytes(length);
            var encoded = Base32.Encode(bytes);
            Assert.Equal(Base32.EncodedLength(length), encoded.Length);
            var decoded = new byte[length];
            Assert.True(Base32.TryDecode(encoded, decoded));
            Assert.Equal(bytes, decoded);
        }
    }
}
