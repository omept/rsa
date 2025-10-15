package checkerr

import "log"

func CheckError(err error) {
	if err != nil {
		log.Fatalln("error: ", err.Error())
	}
}
