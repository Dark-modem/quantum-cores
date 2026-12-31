package gopackages

import "fmt"

func ExampleSummary() {
	fmt.Println(Summary())
	// Output: 14 cores, 178 methods
}

func ExampleEnabled() {
	fmt.Println(Enabled())
	// Output: [ctunnel]
}
