package qrl

// MaxSizeSSZ returns the fixed SSZ size.
func (c *Status) MaxSizeSSZ() int {
	return c.SizeSSZ()
}

// MaxSizeSSZ returns the fixed SSZ size.
func (c *BeaconBlocksByRangeRequest) MaxSizeSSZ() int {
	return c.SizeSSZ()
}
