package body Ubiquiti with SPARK_Mode is

   function U16_BE (Hi, Lo : Byte) return U16
   is (Natural (Hi) * 256 + Natural (Lo));

   --  Walk the TLV fields of a v2 packet body, adding IPINFO addresses to
   --  Result.
   procedure Parse_Fields
     (Fields : Byte_Array; Result : in out Packet; Error : out Status)
   with
     --  An empty array's bounds need not be valid indexes, so require a
     --  non-negative start explicitly.
     Pre  => Fields'First >= 0
             and then Fields'Last < Natural'Last
             and then No_Duplicates (Result),
     Post => No_Duplicates (Result)
             and then Result.Head = Result.Head'Old
             and then Result.Proto = Result.Proto'Old
   is
      Pos     : Natural := Fields'First;
      Kind    : Byte;
      Len     : U16;
      Address : IP_MAC_Address;
   begin
      Error := OK;

      while Pos <= Fields'Last loop
         pragma Loop_Invariant (Pos >= Fields'First);
         pragma Loop_Invariant (No_Duplicates (Result));
         pragma Loop_Invariant (Result.Head = Result.Head'Loop_Entry);
         pragma Loop_Invariant (Result.Proto = Result.Proto'Loop_Entry);
         pragma Loop_Variant (Increases => Pos);

         --  Need 3 bytes: type and a big-endian length.
         if Fields'Last - Pos < 2 then
            Error := Truncated_Field_Header;
            return;
         end if;

         Kind := Fields (Pos);
         Len := U16_BE (Fields (Pos + 1), Fields (Pos + 2));
         Pos := Pos + 3;

         if Len > Fields'Last - Pos + 1 then
            Error := Truncated_Field;
            return;
         end if;

         if Kind = IP_Info then
            if Len < IPInfo_Length then
               Error := Short_IP_Info;
               return;
            end if;

            Address.MAC :=
              [Fields (Pos), Fields (Pos + 1), Fields (Pos + 2),
               Fields (Pos + 3), Fields (Pos + 4), Fields (Pos + 5)];
            Address.IP :=
              [Fields (Pos + 6), Fields (Pos + 7), Fields (Pos + 8),
               Fields (Pos + 9)];

            if not Contains (Result, Address) then
               if Result.Count = Max_Addresses then
                  Error := Too_Many_Addresses;
                  return;
               end if;

               Result.Count := Result.Count + 1;
               Result.Addresses (Result.Count) := Address;
            end if;
         end if;

         Pos := Pos + Len;
      end loop;
   end Parse_Fields;

   procedure Parse (Data : Byte_Array; Result : out Packet; Error : out Status)
   is
      Length : U16;
   begin
      Result := Empty_Packet;

      if Data'Length < Header_Size then
         Error := Too_Short;
         return;
      end if;

      Length := U16_BE (Data (Data'First + 2), Data (Data'First + 3));

      if Length > Data'Length - Header_Size then
         Error := Length_Past_Buffer;
         return;
      end if;

      if Data (Data'First) = 1 and then Data (Data'First + 1) = 0 then
         if Length = 0 then
            Error := Empty_V1;
            return;
         end if;
         Result.Proto := V1;

      elsif Data (Data'First) = 2 then
         Result.Proto := V2;
         --  Only the bytes the header covers; anything after is ignored.
         Parse_Fields
           (Data (Data'First + Header_Size .. Data'First + Header_Size + Length - 1),
            Result,
            Error);
         if Error /= OK then
            Result := Empty_Packet;
            return;
         end if;

      else
         Error := Unsupported;
         return;
      end if;

      Result.Head :=
        (Version => Data (Data'First),
         Cmd     => Data (Data'First + 1),
         Length  => Length);
      Error := OK;
   end Parse;

   Decimal_Digits : constant String (1 .. 10) := "0123456789";
   Hex_Digits     : constant String (1 .. 16) := "0123456789ABCDEF";

   --  A byte in decimal, without the leading space of Byte'Image.
   function Dec (B : Byte) return String
   with Post => Dec'Result'First = 1 and then Dec'Result'Length in 1 .. 3
   is
      N : constant Natural := Natural (B);
   begin
      if N >= 100 then
         return
           [1 => Decimal_Digits (N / 100 + 1),
            2 => Decimal_Digits (N / 10 mod 10 + 1),
            3 => Decimal_Digits (N mod 10 + 1)];
      elsif N >= 10 then
         return
           [1 => Decimal_Digits (N / 10 + 1),
            2 => Decimal_Digits (N mod 10 + 1)];
      else
         return [1 => Decimal_Digits (N + 1)];
      end if;
   end Dec;

   --  A byte as two uppercase hex digits.
   function Hex (B : Byte) return String
   is ([1 => Hex_Digits (Natural (B / 16) + 1),
        2 => Hex_Digits (Natural (B mod 16) + 1)])
   with Post => Hex'Result'First = 1 and then Hex'Result'Length = 2;

   function Image (A : IP_MAC_Address) return String
   is (Dec (A.IP (1)) & "." & Dec (A.IP (2)) & "." & Dec (A.IP (3)) & "."
       & Dec (A.IP (4))
       & " -> "
       & Hex (A.MAC (1)) & ":" & Hex (A.MAC (2)) & ":" & Hex (A.MAC (3)) & ":"
       & Hex (A.MAC (4)) & ":" & Hex (A.MAC (5)) & ":" & Hex (A.MAC (6)));

end Ubiquiti;
